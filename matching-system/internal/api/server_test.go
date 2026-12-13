package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hasegawa/matching-system/internal/config"
	"github.com/hasegawa/matching-system/internal/engine"
	"github.com/hasegawa/matching-system/internal/queue"
	"github.com/hasegawa/matching-system/internal/security"
	"github.com/hasegawa/matching-system/internal/store"
)

// inProcessTransport executes HTTP requests directly against an http.Handler
// (supporting streaming SSE responses via io.Pipe) so tests run deterministically
// without opening TCP sockets.
type inProcessTransport struct {
	handler http.Handler
	useTLS  bool
}

type streamingResponseWriter struct {
	header      http.Header
	pw          *io.PipeWriter
	statusCode  int
	wroteHeader bool
	mu          sync.Mutex
	readyOnce   sync.Once
	readyCh     chan struct{}
}

func newStreamingResponseWriter(pw *io.PipeWriter) *streamingResponseWriter {
	return &streamingResponseWriter{
		header:     make(http.Header),
		pw:         pw,
		statusCode: http.StatusOK,
		readyCh:    make(chan struct{}),
	}
}

func (w *streamingResponseWriter) Header() http.Header { return w.header }

func (w *streamingResponseWriter) WriteHeader(code int) {
	w.mu.Lock()
	if !w.wroteHeader {
		w.statusCode = code
		w.wroteHeader = true
		w.readyOnce.Do(func() { close(w.readyCh) })
	}
	w.mu.Unlock()
}

func (w *streamingResponseWriter) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	return w.pw.Write(p)
}

func (w *streamingResponseWriter) Flush() {
	w.WriteHeader(http.StatusOK)
}

func (t *inProcessTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	cloned := req.Clone(req.Context())
	if t.useTLS {
		cloned.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true}
	}
	if cloned.RemoteAddr == "" {
		cloned.RemoteAddr = "127.0.0.1:44321"
	}

	// Non-streaming fast path via httptest.ResponseRecorder
	if !strings.Contains(cloned.URL.Path, "/match/events") {
		rec := httptest.NewRecorder()
		t.handler.ServeHTTP(rec, cloned)
		res := rec.Result()
		res.Request = req
		return res, nil
	}

	// Streaming SSE path via io.Pipe
	pr, pw := io.Pipe()
	sw := newStreamingResponseWriter(pw)
	go func() {
		defer pw.Close()
		t.handler.ServeHTTP(sw, cloned)
		sw.WriteHeader(http.StatusOK)
	}()

	select {
	case <-sw.readyCh:
	case <-req.Context().Done():
		_ = pw.Close()
		return nil, req.Context().Err()
	}

	headerCopy := sw.header.Clone()
	return &http.Response{
		StatusCode: sw.statusCode,
		Status:     http.StatusText(sw.statusCode),
		Header:     headerCopy,
		Body:       pr,
		Request:    req,
	}, nil
}

type testEnv struct {
	baseURL string
	handler http.Handler
	memDB   *store.MemoryStore
	backend *queue.MemoryBackend
	useTLS  bool
}

func setupTestEnv(t *testing.T, useTLS bool) *testEnv {
	t.Helper()
	masterKey := make([]byte, 32)
	if _, err := rand.Read(masterKey); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Env:              "test",
		StandaloneMode:   true,
		MasterKey:        masterKey,
		TLSEnabled:       useTLS,
		CookieSecure:     useTLS,
		AllowedOrigins:   []string{"https://localhost:8443"},
		AvatarDir:        t.TempDir(),
		MatcherWorkers:   2,
		PersisterWorkers: 2,
		BaseRatingWindow: 150,
		MaxRatingWindow:  600,
	}

	kr, err := security.NewKeyRing(cfg.MasterKey)
	if err != nil {
		t.Fatal(err)
	}
	st, err := security.NewSafeStorage(cfg.AvatarDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	backend := queue.NewMemoryBackend()
	memDB := store.NewMemoryStore(kr)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	matcher := engine.NewMatcher(backend, cfg.MatcherWorkers, cfg.BaseRatingWindow, cfg.MaxRatingWindow)
	persister := engine.NewPersister(backend, memDB, cfg.PersisterWorkers)
	go matcher.Run(ctx)
	go persister.Run(ctx)

	apiSrv, err := NewServer(cfg, kr, st, backend, memDB)
	if err != nil {
		t.Fatal(err)
	}

	baseURL := "https://localhost:8443"
	if !useTLS {
		baseURL = "http://localhost:8080"
	}
	return &testEnv{
		baseURL: baseURL,
		handler: apiSrv.Handler(),
		memDB:   memDB,
		backend: backend,
		useTLS:  useTLS,
	}
}

func newTestClient(t *testing.T, env *testEnv) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Jar:       jar,
		Transport: &inProcessTransport{handler: env.handler, useTLS: env.useTLS},
	}
}

func fetchCSRF(t *testing.T, client *http.Client, baseURL string) string {
	t.Helper()
	resp, err := client.Get(baseURL + "/api/v1/csrf-token")
	if err != nil {
		t.Fatalf("GET csrf-token: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("csrf-token status=%d", resp.StatusCode)
	}
	var body struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	return body.CSRFToken
}

func postJSON(t *testing.T, client *http.Client, url, csrf string, payload any) *http.Response {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if csrf != "" {
		req.Header.Set(security.CSRFHeaderName, csrf)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestEndToEndMatching_QueuePubSub_Encryption_And_Security(t *testing.T) {
	env := setupTestEnv(t, true)
	c1 := newTestClient(t, env)
	c2 := newTestClient(t, env)
	c3 := newTestClient(t, env)

	// 1. Security Headers & XSS auto-escaping on HTML dashboard
	resp, err := c1.Get(env.baseURL + "/?name=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	htmlBody := string(htmlBytes)
	if strings.Contains(htmlBody, "<script>alert(1)</script>") {
		t.Fatal("XSS payload was not escaped in HTML template")
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "'nonce-") {
		t.Fatalf("missing CSP nonce header: %q", resp.Header.Get("Content-Security-Policy"))
	}
	if resp.Header.Get("Strict-Transport-Security") == "" {
		t.Fatal("missing HSTS header on TLS response")
	}
	if resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatal("missing X-Frame-Options: DENY")
	}

	// 2. CSRF protection blocks unauthenticated POST without CSRF token
	blockedResp := postJSON(t, c1, env.baseURL+"/api/v1/users", "", map[string]any{
		"username": "alice_1",
		"email":    "alice@example.com",
		"password": "StrongPassword!123",
	})
	blockedResp.Body.Close()
	if blockedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 CSRF block, got %d", blockedResp.StatusCode)
	}

	// 3. Register players (verifying PII is encrypted at rest) & Login
	registerAndLogin := func(client *http.Client, username, email string, rating int) (userID, csrf string) {
		csrf = fetchCSRF(t, client, env.baseURL)
		r := postJSON(t, client, env.baseURL+"/api/v1/users", csrf, map[string]any{
			"username": username,
			"email":    email,
			"password": "StrongPassword!123",
			"rating":   rating,
			"region":   "ap-northeast-1",
			"note":     "ready to play",
		})
		defer r.Body.Close()
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("register %s failed: status=%d", username, r.StatusCode)
		}
		var regOut struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&regOut); err != nil {
			t.Fatal(err)
		}
		userID = regOut.ID

		// Verify email is encrypted at rest in Store
		encEmail, _, ok := env.memDB.RawEncryptedUserForTest(userID)
		if !ok || strings.Contains(string(encEmail), email) {
			t.Fatalf("expected encrypted email in store for %s", username)
		}

		// Login
		lr := postJSON(t, client, env.baseURL+"/api/v1/login", csrf, map[string]any{
			"username": username,
			"password": "StrongPassword!123",
		})
		defer lr.Body.Close()
		if lr.StatusCode != http.StatusOK {
			t.Fatalf("login %s failed: status=%d", username, lr.StatusCode)
		}
		var loginOut struct {
			CSRFToken string `json:"csrf_token"`
		}
		if err := json.NewDecoder(lr.Body).Decode(&loginOut); err != nil {
			t.Fatal(err)
		}
		return userID, loginOut.CSRFToken
	}

	u1ID, csrf1 := registerAndLogin(c1, "player_alpha", "alpha@example.com", 1520)
	u2ID, csrf2 := registerAndLogin(c2, "player_beta", "beta@example.com", 1560)
	_, _ = registerAndLogin(c3, "player_gamma", "gamma@example.com", 1500)

	// 4. Open Pub/Sub SSE stream for Player 1 BEFORE enqueueing
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer sseCancel()
	sseReq, err := http.NewRequestWithContext(sseCtx, http.MethodGet, env.baseURL+"/api/v1/match/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	sseResp, err := c1.Do(sseReq)
	if err != nil {
		t.Fatalf("SSE connect failed: %v", err)
	}
	defer sseResp.Body.Close()

	matchCh := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(sseResp.Body)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "data: ") && strings.Contains(line, `"match_id"`) {
				matchCh <- strings.TrimPrefix(line, "data: ")
				return
			}
		}
	}()

	time.Sleep(30 * time.Millisecond)

	// 5. Enqueue both players (Queue -> Matcher -> Pub/Sub + Async Persist Queue)
	start := time.Now()
	e1 := postJSON(t, c1, env.baseURL+"/api/v1/match/enqueue", csrf1, map[string]string{
		"mode":   "ranked_1v1",
		"region": "ap-northeast-1",
	})
	e1.Body.Close()
	if e1.StatusCode != http.StatusAccepted {
		t.Fatalf("enqueue p1 status=%d", e1.StatusCode)
	}

	e2 := postJSON(t, c2, env.baseURL+"/api/v1/match/enqueue", csrf2, map[string]string{
		"mode":   "ranked_1v1",
		"region": "ap-northeast-1",
	})
	e2.Body.Close()
	if e2.StatusCode != http.StatusAccepted {
		t.Fatalf("enqueue p2 status=%d", e2.StatusCode)
	}

	var matchID string
	select {
	case payload := <-matchCh:
		var notif queue.MatchNotification
		if err := json.Unmarshal([]byte(payload), &notif); err != nil {
			t.Fatal(err)
		}
		matchID = notif.Match.MatchID
		if !((notif.Match.Player1ID == u1ID && notif.Match.Player2ID == u2ID) ||
			(notif.Match.Player1ID == u2ID && notif.Match.Player2ID == u1ID)) {
			t.Fatalf("unexpected players in match: %+v", notif.Match)
		}
		t.Logf("Pub/Sub SSE match received in %v (match_id=%s)", time.Since(start), matchID)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Pub/Sub SSE match notification")
	}

	// 6. Verify async Persister wrote the match to Store
	deadline := time.Now().Add(2 * time.Second)
	for {
		m, err := env.memDB.GetMatchByID(context.Background(), matchID)
		if err == nil && m.MatchID == matchID {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("async persister did not save match %s in time: %v", matchID, err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 7. IDOR check: Player 3 cannot view Player 1 & 2's match
	idorResp, err := c3.Get(env.baseURL + "/api/v1/matches/" + matchID)
	if err != nil {
		t.Fatal(err)
	}
	idorResp.Body.Close()
	if idorResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 IDOR block for third party, got %d", idorResp.StatusCode)
	}

	// 8. SQLi sort allowlist check on /api/v1/matches?sort=...
	sqliResp, err := c1.Get(env.baseURL + "/api/v1/matches?sort=created_at;DROP%20TABLE%20matches")
	if err != nil {
		t.Fatal(err)
	}
	sqliResp.Body.Close()
	if sqliResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for disallowed sort SQLi attempt, got %d", sqliResp.StatusCode)
	}

	// 9. Avatar upload & Path Traversal check
	pngBytes := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D}
	upReq, _ := http.NewRequest(http.MethodPost, env.baseURL+"/api/v1/avatars", bytes.NewReader(pngBytes))
	upReq.Header.Set(security.CSRFHeaderName, csrf1)
	upResp, err := c1.Do(upReq)
	if err != nil {
		t.Fatal(err)
	}
	defer upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated {
		t.Fatalf("avatar upload status=%d", upResp.StatusCode)
	}
	var upOut struct {
		AvatarKey string `json:"avatar_key"`
	}
	_ = json.NewDecoder(upResp.Body).Decode(&upOut)

	dlResp, err := c1.Get(env.baseURL + "/api/v1/avatars/" + upOut.AvatarKey)
	if err != nil {
		t.Fatal(err)
	}
	dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK || dlResp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("avatar download failed: status=%d", dlResp.StatusCode)
	}

	travResp, err := c1.Get(env.baseURL + "/api/v1/avatars/..%2f..%2fetc%2fpasswd")
	if err != nil {
		t.Fatal(err)
	}
	travResp.Body.Close()
	if travResp.StatusCode != http.StatusBadRequest && travResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected path traversal rejection, got %d", travResp.StatusCode)
	}
}
