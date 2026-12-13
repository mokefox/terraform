package api

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/hasegawa/matching-system/internal/config"
	"github.com/hasegawa/matching-system/internal/domain"
	"github.com/hasegawa/matching-system/internal/queue"
	"github.com/hasegawa/matching-system/internal/security"
	"github.com/hasegawa/matching-system/internal/store"
)

//go:embed templates/index.html
var templateFS embed.FS

type ctxKeySession struct{}

const (
	sessionCookieDefault = "session_id"
	sessionCookieHost    = "__Host-session"
	sessionTTL           = 12 * time.Hour
)

// Server exposes the hardened HTTPS/HTTP API for user auth, async matchmaking,
// real-time Pub/Sub SSE notifications, and Path-Traversal-guarded avatar storage.
type Server struct {
	cfg         *config.Config
	keyring     *security.KeyRing
	csrf        *security.CSRFProtector
	rateLimiter *security.RateLimiter
	storage     *security.SafeStorage
	backend     queue.Backend
	store       store.Store
	tmpl        *template.Template
	mux         *http.ServeMux
}

func NewServer(
	cfg *config.Config,
	keyring *security.KeyRing,
	storage *security.SafeStorage,
	backend queue.Backend,
	st store.Store,
) (*Server, error) {
	tmpl, err := template.ParseFS(templateFS, "templates/index.html")
	if err != nil {
		return nil, fmt.Errorf("parse html template: %w", err)
	}

	s := &Server{
		cfg:         cfg,
		keyring:     keyring,
		csrf:        security.NewCSRFProtector(keyring.CSRFSecret(), cfg.CookieSecure, cfg.AllowedOrigins),
		rateLimiter: security.NewRateLimiter(30, 60),
		storage:     storage,
		backend:     backend,
		store:       st,
		tmpl:        tmpl,
		mux:         http.NewServeMux(),
	}
	s.registerRoutes()
	return s, nil
}

// Handler returns the root HTTP handler wrapped with security headers and rate limiting.
func (s *Server) Handler() http.Handler {
	h := http.Handler(s.mux)
	h = s.rateLimitMiddleware(h)
	h = security.SecurityHeadersMiddleware(s.cfg.TLSEnabled)(h)
	return h
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("GET /", s.handleIndex)
	s.mux.HandleFunc("GET /api/v1/csrf-token", s.withOptionalAuth(s.handleGetCSRFToken))

	s.mux.HandleFunc("POST /api/v1/users", s.withOptionalAuth(s.withCSRF(s.handleRegisterUser)))
	s.mux.HandleFunc("POST /api/v1/login", s.withOptionalAuth(s.withCSRF(s.handleLogin)))
	s.mux.HandleFunc("POST /api/v1/logout", s.withAuth(s.withCSRF(s.handleLogout)))

	s.mux.HandleFunc("POST /api/v1/match/enqueue", s.withAuth(s.withCSRF(s.handleEnqueueMatch)))
	s.mux.HandleFunc("DELETE /api/v1/match/cancel", s.withAuth(s.withCSRF(s.handleCancelMatch)))
	s.mux.HandleFunc("GET /api/v1/match/events", s.withAuth(s.handleMatchEventsSSE))
	s.mux.HandleFunc("GET /api/v1/matches", s.withAuth(s.handleListMatches))
	s.mux.HandleFunc("GET /api/v1/matches/{id}", s.withAuth(s.handleGetMatch))

	s.mux.HandleFunc("POST /api/v1/avatars", s.withAuth(s.withCSRF(s.handleUploadAvatar)))
	s.mux.HandleFunc("GET /api/v1/avatars/{filename}", s.withAuth(s.handleDownloadAvatar))
}

func (s *Server) sessionCookieName() string {
	if s.cfg.CookieSecure {
		return sessionCookieHost
	}
	return sessionCookieDefault
}

func hashSessionToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (s *Server) rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.rateLimiter.Allow(security.ClientIP(r)) {
			security.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) extractSession(r *http.Request) (*domain.Session, bool) {
	cookie, err := r.Cookie(s.sessionCookieName())
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		return nil, false
	}
	sess, err := s.backend.GetSession(r.Context(), hashSessionToken(cookie.Value))
	if err != nil {
		return nil, false
	}
	return sess, true
}

func (s *Server) withOptionalAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if sess, ok := s.extractSession(r); ok {
			ctx := context.WithValue(r.Context(), ctxKeySession{}, sess)
			r = r.WithContext(ctx)
		}
		next(w, r)
	}
}

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.extractSession(r)
		if !ok {
			security.WriteError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		ctx := context.WithValue(r.Context(), ctxKeySession{}, sess)
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) withCSRF(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sessID := "anon"
		if sess, ok := sessionFromContext(r.Context()); ok {
			sessID = sess.ID
		}
		if err := s.csrf.ValidateRequest(r, sessID); err != nil {
			security.WriteError(w, http.StatusForbidden, "csrf_failed", err.Error())
			return
		}
		next(w, r)
	}
}

func sessionFromContext(ctx context.Context) (*domain.Session, bool) {
	sess, ok := ctx.Value(ctxKeySession{}).(*domain.Session)
	return sess, ok && sess != nil
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	security.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	displayName := "Guest"
	if raw := r.URL.Query().Get("name"); raw != "" {
		if len(raw) > 64 {
			raw = raw[:64]
		}
		displayName = raw
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = s.tmpl.Execute(w, map[string]string{
		"Nonce":       security.CSPNonceFromContext(r.Context()),
		"DisplayName": displayName,
	})
}

func (s *Server) handleGetCSRFToken(w http.ResponseWriter, r *http.Request) {
	sessID := "anon"
	if sess, ok := sessionFromContext(r.Context()); ok {
		sessID = sess.ID
	}
	tok, err := s.csrf.IssueToken(w, sessID)
	if err != nil {
		security.WriteError(w, http.StatusInternalServerError, "internal_error", "could not issue csrf token")
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]string{"csrf_token": tok})
}

type registerRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
	Rating   int    `json:"rating"`
	Region   string `json:"region"`
	Note     string `json:"note"`
}

func (s *Server) handleRegisterUser(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if err := decodeStrictJSON(w, r, &req, 8192); err != nil {
		security.WriteError(w, http.StatusBadRequest, "invalid_json", "invalid request payload")
		return
	}

	username, err := security.ValidateUsername(req.Username)
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, "invalid_username", "username must be 3-32 alphanumeric/_/- characters")
		return
	}
	email, err := security.ValidateEmail(req.Email)
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, "invalid_email", "invalid email address")
		return
	}
	region := req.Region
	if region == "" {
		region = "ap-northeast-1"
	}
	if region, err = security.ValidateRegion(region); err != nil {
		security.WriteError(w, http.StatusBadRequest, "invalid_region", "unsupported region")
		return
	}
	rating := req.Rating
	if rating == 0 {
		rating = 1500
	}
	if rating, err = security.ValidateRating(rating); err != nil {
		security.WriteError(w, http.StatusBadRequest, "invalid_rating", "rating must be between 100 and 4000")
		return
	}
	note, err := security.ValidateSafeText(req.Note, 256)
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, "unsafe_text", "disallowed characters in note")
		return
	}
	pwHash, err := security.HashPassword(req.Password)
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, "weak_password", "password must be 8-128 characters")
		return
	}

	now := time.Now().UTC()
	user := &domain.User{
		ID:           uuid.NewString(),
		Username:     username,
		Email:        email,
		Note:         note,
		PasswordHash: pwHash,
		Rating:       rating,
		Region:       region,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	if err := s.store.CreateUser(r.Context(), user); err != nil {
		if errors.Is(err, store.ErrDuplicateUser) {
			security.WriteError(w, http.StatusConflict, "duplicate_user", "username or email already registered")
			return
		}
		security.WriteError(w, http.StatusInternalServerError, "storage_error", "failed to create user")
		return
	}

	// Offload audit event asynchronously via queue
	_ = s.backend.EnqueuePersistJob(r.Context(), &queue.PersistJob{
		Audit: &domain.AuditEvent{
			ID:        uuid.NewString(),
			EventType: "USER_REGISTERED",
			ActorID:   user.ID,
			Details:   map[string]string{"username": user.Username, "region": user.Region},
			IPHash:    s.keyring.PseudonymizeIP(security.ClientIP(r)),
			CreatedAt: now,
		},
	})

	security.WriteJSON(w, http.StatusCreated, map[string]any{
		"id":       user.ID,
		"username": user.Username,
		"rating":   user.Rating,
		"region":   user.Region,
	})
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeStrictJSON(w, r, &req, 4096); err != nil {
		security.WriteError(w, http.StatusBadRequest, "invalid_json", "invalid request payload")
		return
	}
	username, err := security.ValidateUsername(req.Username)
	if err != nil {
		security.WriteError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}

	user, err := s.store.GetUserByUsername(r.Context(), username)
	if err != nil || !security.VerifyPassword(req.Password, user.PasswordHash) {
		security.WriteError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}

	rawToken, err := security.GenerateRandomToken(32)
	if err != nil {
		security.WriteError(w, http.StatusInternalServerError, "internal_error", "session creation failed")
		return
	}
	sess := &domain.Session{
		ID:        uuid.NewString(),
		UserID:    user.ID,
		Username:  user.Username,
		Rating:    user.Rating,
		Region:    user.Region,
		ExpiresAt: time.Now().UTC().Add(sessionTTL),
	}
	if err := s.backend.SaveSession(r.Context(), hashSessionToken(rawToken), sess, sessionTTL); err != nil {
		security.WriteError(w, http.StatusInternalServerError, "session_error", "failed to store session")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     s.sessionCookieName(),
		Value:    rawToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})

	// Rotate CSRF token to bind it to the newly created authenticated session ID
	csrfTok, err := s.csrf.IssueToken(w, sess.ID)
	if err != nil {
		security.WriteError(w, http.StatusInternalServerError, "csrf_error", "failed to issue csrf token")
		return
	}

	security.WriteJSON(w, http.StatusOK, map[string]any{
		"user_id":    user.ID,
		"username":   user.Username,
		"rating":     user.Rating,
		"region":     user.Region,
		"csrf_token": csrfTok,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(s.sessionCookieName()); err == nil && cookie.Value != "" {
		_ = s.backend.DeleteSession(r.Context(), hashSessionToken(cookie.Value))
	}
	http.SetCookie(w, &http.Cookie{
		Name:     s.sessionCookieName(),
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	security.WriteJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

type enqueueMatchRequest struct {
	Mode   string `json:"mode"`
	Region string `json:"region"`
}

func (s *Server) handleEnqueueMatch(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFromContext(r.Context())

	var req enqueueMatchRequest
	if err := decodeStrictJSON(w, r, &req, 2048); err != nil {
		security.WriteError(w, http.StatusBadRequest, "invalid_json", "invalid request payload")
		return
	}
	mode, err := security.ValidateMode(req.Mode)
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, "invalid_mode", "unsupported game mode")
		return
	}
	region := req.Region
	if region == "" {
		region = sess.Region
	}
	if region, err = security.ValidateRegion(region); err != nil {
		security.WriteError(w, http.StatusBadRequest, "invalid_region", "unsupported region")
		return
	}

	ticket := &domain.MatchTicket{
		TicketID:   uuid.NewString(),
		UserID:     sess.UserID,
		Username:   sess.Username,
		Mode:       mode,
		Region:     region,
		Rating:     sess.Rating,
		EnqueuedAt: time.Now().UTC(),
	}
	// Non-blocking enqueue to Valkey Stream; zero MySQL queries on the hot path!
	if err := s.backend.EnqueueMatchRequest(r.Context(), ticket); err != nil {
		security.WriteError(w, http.StatusServiceUnavailable, "queue_unavailable", "failed to enqueue match request")
		return
	}

	security.WriteJSON(w, http.StatusAccepted, map[string]any{
		"ticket_id": ticket.TicketID,
		"status":    "QUEUED",
		"mode":      ticket.Mode,
		"region":    ticket.Region,
	})
}

func (s *Server) handleCancelMatch(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFromContext(r.Context())
	mode, err := security.ValidateMode(r.URL.Query().Get("mode"))
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, "invalid_mode", "unsupported mode")
		return
	}
	region := r.URL.Query().Get("region")
	if region == "" {
		region = sess.Region
	}
	if region, err = security.ValidateRegion(region); err != nil {
		security.WriteError(w, http.StatusBadRequest, "invalid_region", "unsupported region")
		return
	}

	if err := s.backend.RemoveFromPool(r.Context(), mode, region, sess.UserID); err != nil {
		security.WriteError(w, http.StatusInternalServerError, "cancel_failed", "could not remove from pool")
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]string{"status": "CANCELLED"})
}

func (s *Server) handleMatchEventsSSE(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFromContext(r.Context())
	flusher, ok := w.(http.Flusher)
	if !ok {
		security.WriteError(w, http.StatusInternalServerError, "streaming_unsupported", "SSE not supported")
		return
	}

	ch, cancel, err := s.backend.SubscribeUserNotifications(r.Context(), sess.UserID)
	if err != nil {
		security.WriteError(w, http.StatusServiceUnavailable, "pubsub_error", "could not subscribe to events")
		return
	}
	defer cancel()

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, "event: connected\ndata: {\"status\":\"listening\"}\n\n")
	flusher.Flush()

	keepAlive := time.NewTicker(15 * time.Second)
	defer keepAlive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepAlive.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		case notif, open := <-ch:
			if !open {
				return
			}
			b, err := json.Marshal(notif)
			if err != nil {
				continue
			}
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", notif.EventType, b)
			flusher.Flush()
		}
	}
}

func (s *Server) handleGetMatch(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFromContext(r.Context())
	matchID, err := security.ValidateUUID(r.PathValue("id"))
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, "invalid_match_id", "invalid match id")
		return
	}

	match, err := s.backend.GetCachedMatch(r.Context(), matchID)
	if err != nil {
		match, err = s.store.GetMatchByID(r.Context(), matchID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				security.WriteError(w, http.StatusNotFound, "not_found", "match not found")
				return
			}
			security.WriteError(w, http.StatusInternalServerError, "lookup_failed", "could not retrieve match")
			return
		}
	}

	// IDOR guard: ensure caller is a participant of this match.
	if match.Player1ID != sess.UserID && match.Player2ID != sess.UserID {
		security.WriteError(w, http.StatusForbidden, "forbidden", "access denied")
		return
	}

	security.WriteJSON(w, http.StatusOK, match)
}

func (s *Server) handleListMatches(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFromContext(r.Context())
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		security.WriteError(w, http.StatusBadRequest, "invalid_query", "malformed query parameters")
		return
	}
	sortBy := q.Get("sort")
	limit := 20
	if rawLim := q.Get("limit"); rawLim != "" {
		if n, err := strconv.Atoi(rawLim); err == nil {
			limit = n
		}
	}
	matches, err := s.store.ListUserMatches(r.Context(), sess.UserID, sortBy, limit)
	if err != nil {
		if errors.Is(err, security.ErrDisallowedColumn) {
			security.WriteError(w, http.StatusBadRequest, "invalid_sort", "disallowed sort column")
			return
		}
		security.WriteError(w, http.StatusInternalServerError, "query_failed", "could not list matches")
		return
	}
	security.WriteJSON(w, http.StatusOK, map[string]any{"matches": matches})
}

func (s *Server) handleUploadAvatar(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFromContext(r.Context())
	r.Body = http.MaxBytesReader(w, r.Body, security.MaxAvatarBytes+4096)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		security.WriteError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "avatar exceeds size limit")
		return
	}

	key, mimeType, err := s.storage.SaveAvatar(data)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, security.ErrFileTooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		security.WriteError(w, status, "invalid_avatar", err.Error())
		return
	}
	if err := s.store.UpdateAvatarKey(r.Context(), sess.UserID, key); err != nil {
		security.WriteError(w, http.StatusInternalServerError, "storage_error", "failed to save avatar key")
		return
	}

	security.WriteJSON(w, http.StatusCreated, map[string]string{
		"avatar_key": key,
		"mime_type":  mimeType,
	})
}

func (s *Server) handleDownloadAvatar(w http.ResponseWriter, r *http.Request) {
	// Extract raw filename directly from URL path tail if needed, or PathValue
	filename := r.PathValue("filename")
	data, mimeType, err := s.storage.OpenAvatar(filename)
	if err != nil {
		if errors.Is(err, security.ErrPathTraversal) {
			security.WriteError(w, http.StatusBadRequest, "invalid_filename", "path traversal rejected")
			return
		}
		security.WriteError(w, http.StatusNotFound, "not_found", "avatar not found")
		return
	}

	w.Header().Set("Content-Type", mimeType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	// Reject trailing garbage after JSON object
	if dec.More() {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}
