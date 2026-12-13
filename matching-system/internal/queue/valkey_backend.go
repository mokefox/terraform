package queue

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/hasegawa/matching-system/internal/domain"
	"github.com/valkey-io/valkey-go"
)

const (
	streamMatchReq     = "stream:match:requests"
	groupMatchReq      = "cg:matcher"
	streamMatchPersist = "stream:match:persist"
	groupMatchPersist  = "cg:persister"
)

// Atomic Lua script: finds the first queued opponent in the sorted set within [minRating, maxRating]
// who is not selfUserID, removes them from the pool ZSET and ticket hash atomically, and returns their JSON ticket.
const popOpponentLua = `
local poolKey = KEYS[1]
local ticketHash = KEYS[2]
local minScore = ARGV[1]
local maxScore = ARGV[2]
local selfID = ARGV[3]

local candidates = redis.call('ZRANGEBYSCORE', poolKey, minScore, maxScore, 'LIMIT', 0, 10)
for _, uid in ipairs(candidates) do
	if uid ~= selfID then
		local raw = redis.call('HGET', ticketHash, uid)
		redis.call('ZREM', poolKey, uid)
		redis.call('HDEL', ticketHash, uid)
		if raw then
			return raw
		end
	end
end
return nil
`

// ValkeyBackend implements Backend using github.com/valkey-io/valkey-go
// (Valkey Streams, Sorted Sets + Lua atomic matching, Pub/Sub, and TTL Cache).
type ValkeyBackend struct {
	client valkey.Client
}

// NewValkeyBackend connects to Valkey with optional TLS encryption.
func NewValkeyBackend(addr, password string, tlsCfg *tls.Config) (*ValkeyBackend, error) {
	opt := valkey.ClientOption{
		InitAddress:  []string{addr},
		Password:     password,
		TLSConfig:    tlsCfg,
		DisableCache: false,
	}
	client, err := valkey.NewClient(opt)
	if err != nil {
		return nil, fmt.Errorf("connect valkey: %w", err)
	}
	return &ValkeyBackend{client: client}, nil
}

func (v *ValkeyBackend) Close() error {
	v.client.Close()
	return nil
}

func (v *ValkeyBackend) EnsureGroups(ctx context.Context) error {
	for _, pair := range [][2]string{
		{streamMatchReq, groupMatchReq},
		{streamMatchPersist, groupMatchPersist},
	} {
		err := v.client.Do(ctx,
			v.client.B().XgroupCreate().Key(pair[0]).Group(pair[1]).Id("0").Mkstream().Build(),
		).Error()
		if err != nil && !strings.Contains(err.Error(), "BUSYGROUP") {
			return fmt.Errorf("xgroup create %s: %w", pair[0], err)
		}
	}
	return nil
}

func (v *ValkeyBackend) EnqueueMatchRequest(ctx context.Context, ticket *domain.MatchTicket) error {
	raw, err := marshalJSON(ticket)
	if err != nil {
		return err
	}
	return v.client.Do(ctx,
		v.client.B().Xadd().Key(streamMatchReq).Id("*").FieldValue().FieldValue("payload", string(raw)).Build(),
	).Error()
}

func (v *ValkeyBackend) ReadMatchRequests(ctx context.Context, consumer string, count int64, block time.Duration) ([]StreamMessage, error) {
	return v.readStreamGroup(ctx, streamMatchReq, groupMatchReq, consumer, count, block)
}

func (v *ValkeyBackend) AckMatchRequest(ctx context.Context, msgID string) error {
	return v.client.Do(ctx,
		v.client.B().Xack().Key(streamMatchReq).Group(groupMatchReq).Id(msgID).Build(),
	).Error()
}

func (v *ValkeyBackend) EnqueuePersistJob(ctx context.Context, job *PersistJob) error {
	raw, err := marshalJSON(job)
	if err != nil {
		return err
	}
	return v.client.Do(ctx,
		v.client.B().Xadd().Key(streamMatchPersist).Id("*").FieldValue().FieldValue("payload", string(raw)).Build(),
	).Error()
}

func (v *ValkeyBackend) ReadPersistJobs(ctx context.Context, consumer string, count int64, block time.Duration) ([]StreamMessage, error) {
	return v.readStreamGroup(ctx, streamMatchPersist, groupMatchPersist, consumer, count, block)
}

func (v *ValkeyBackend) AckPersistJob(ctx context.Context, msgID string) error {
	return v.client.Do(ctx,
		v.client.B().Xack().Key(streamMatchPersist).Group(groupMatchPersist).Id(msgID).Build(),
	).Error()
}

func (v *ValkeyBackend) readStreamGroup(ctx context.Context, stream, group, consumer string, count int64, block time.Duration) ([]StreamMessage, error) {
	resp := v.client.Do(ctx,
		v.client.B().Xreadgroup().Group(group, consumer).Count(count).Block(block.Milliseconds()).Streams().Key(stream).Id(">").Build(),
	)
	if err := resp.Error(); err != nil {
		if valkey.IsValkeyNil(err) {
			return nil, nil
		}
		return nil, err
	}
	streams, err := resp.AsXRead()
	if err != nil {
		if valkey.IsValkeyNil(err) {
			return nil, nil
		}
		return nil, err
	}

	entries, ok := streams[stream]
	if !ok {
		return nil, nil
	}
	msgs := make([]StreamMessage, 0, len(entries))
	for _, entry := range entries {
		payload := entry.FieldValues["payload"]
		msgs = append(msgs, StreamMessage{
			ID:      entry.ID,
			Payload: []byte(payload),
		})
	}
	return msgs, nil
}

func poolKeys(mode, region string) (string, string) {
	return fmt.Sprintf("match:pool:%s:%s", mode, region),
		fmt.Sprintf("match:tickets:%s:%s", mode, region)
}

func (v *ValkeyBackend) AddToPool(ctx context.Context, ticket *domain.MatchTicket) error {
	poolKey, ticketHash := poolKeys(ticket.Mode, ticket.Region)
	raw, err := marshalJSON(ticket)
	if err != nil {
		return err
	}
	resps := v.client.DoMulti(ctx,
		v.client.B().Hset().Key(ticketHash).FieldValue().FieldValue(ticket.UserID, string(raw)).Build(),
		v.client.B().Zadd().Key(poolKey).ScoreMember().ScoreMember(float64(ticket.Rating), ticket.UserID).Build(),
	)
	for _, r := range resps {
		if err := r.Error(); err != nil {
			return err
		}
	}
	return nil
}

func (v *ValkeyBackend) PopCompatibleOpponent(ctx context.Context, self *domain.MatchTicket, minRating, maxRating int) (*domain.MatchTicket, error) {
	poolKey, ticketHash := poolKeys(self.Mode, self.Region)
	resp := v.client.Do(ctx,
		v.client.B().Eval().Script(popOpponentLua).Numkeys(2).
			Key(poolKey, ticketHash).
			Arg(strconv.Itoa(minRating), strconv.Itoa(maxRating), self.UserID).
			Build(),
	)
	if err := resp.Error(); err != nil {
		if valkey.IsValkeyNil(err) {
			return nil, nil
		}
		return nil, err
	}
	raw, err := resp.ToString()
	if err != nil {
		if valkey.IsValkeyNil(err) {
			return nil, nil
		}
		return nil, err
	}
	if raw == "" {
		return nil, nil
	}
	return unmarshalJSON[domain.MatchTicket]([]byte(raw))
}

func (v *ValkeyBackend) RemoveFromPool(ctx context.Context, mode, region, userID string) error {
	poolKey, ticketHash := poolKeys(mode, region)
	resps := v.client.DoMulti(ctx,
		v.client.B().Zrem().Key(poolKey).Member(userID).Build(),
		v.client.B().Hdel().Key(ticketHash).Field(userID).Build(),
	)
	for _, r := range resps {
		if err := r.Error(); err != nil {
			return err
		}
	}
	return nil
}

func userPubSubChannel(userID string) string {
	return "pubsub:match:user:" + userID
}

func (v *ValkeyBackend) PublishMatchNotification(ctx context.Context, userID string, notif *MatchNotification) error {
	raw, err := marshalJSON(notif)
	if err != nil {
		return err
	}
	return v.client.Do(ctx,
		v.client.B().Publish().Channel(userPubSubChannel(userID)).Message(string(raw)).Build(),
	).Error()
}

func (v *ValkeyBackend) SubscribeUserNotifications(ctx context.Context, userID string) (<-chan *MatchNotification, func(), error) {
	subCtx, cancel := context.WithCancel(ctx)
	ch := make(chan *MatchNotification, 16)
	channelName := userPubSubChannel(userID)

	go func() {
		defer close(ch)
		_ = v.client.Receive(subCtx, v.client.B().Subscribe().Channel(channelName).Build(), func(msg valkey.PubSubMessage) {
			var notif MatchNotification
			if err := json.Unmarshal([]byte(msg.Message), &notif); err != nil {
				return
			}
			select {
			case ch <- &notif:
			default:
			}
		})
	}()

	return ch, cancel, nil
}

func sessionKey(tokenHash string) string {
	return "session:" + tokenHash
}

func (v *ValkeyBackend) SaveSession(ctx context.Context, tokenHash string, sess *domain.Session, ttl time.Duration) error {
	raw, err := marshalJSON(sess)
	if err != nil {
		return err
	}
	return v.client.Do(ctx,
		v.client.B().Set().Key(sessionKey(tokenHash)).Value(string(raw)).Ex(ttl).Build(),
	).Error()
}

func (v *ValkeyBackend) GetSession(ctx context.Context, tokenHash string) (*domain.Session, error) {
	resp := v.client.Do(ctx, v.client.B().Get().Key(sessionKey(tokenHash)).Build())
	if err := resp.Error(); err != nil {
		if valkey.IsValkeyNil(err) {
			return nil, ErrSessionNotFound
		}
		return nil, err
	}
	raw, err := resp.AsBytes()
	if err != nil {
		return nil, ErrSessionNotFound
	}
	return unmarshalJSON[domain.Session](raw)
}

func (v *ValkeyBackend) DeleteSession(ctx context.Context, tokenHash string) error {
	return v.client.Do(ctx, v.client.B().Del().Key(sessionKey(tokenHash)).Build()).Error()
}

func matchCacheKey(matchID string) string {
	return "match:result:" + matchID
}

func (v *ValkeyBackend) CacheMatch(ctx context.Context, match *domain.MatchResult, ttl time.Duration) error {
	raw, err := marshalJSON(match)
	if err != nil {
		return err
	}
	return v.client.Do(ctx,
		v.client.B().Set().Key(matchCacheKey(match.MatchID)).Value(string(raw)).Ex(ttl).Build(),
	).Error()
}

func (v *ValkeyBackend) GetCachedMatch(ctx context.Context, matchID string) (*domain.MatchResult, error) {
	resp := v.client.Do(ctx, v.client.B().Get().Key(matchCacheKey(matchID)).Build())
	if err := resp.Error(); err != nil {
		if valkey.IsValkeyNil(err) || errors.Is(err, valkey.Nil) {
			return nil, ErrMatchNotFound
		}
		return nil, err
	}
	raw, err := resp.AsBytes()
	if err != nil {
		return nil, ErrMatchNotFound
	}
	return unmarshalJSON[domain.MatchResult](raw)
}
