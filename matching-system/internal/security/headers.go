package security

import (
	"context"
	"net/http"
)

type ctxKeyNonce struct{}

// CSPNonceFromContext returns the cryptographic per-request CSP nonce.
func CSPNonceFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKeyNonce{}).(string); ok {
		return v
	}
	return ""
}

// SecurityHeadersMiddleware injects defense-in-depth HTTP security headers
// including a cryptographic per-request Content-Security-Policy (CSP) nonce against XSS.
func SecurityHeadersMiddleware(tlsEnabled bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nonce, err := GenerateRandomToken(16)
			if err != nil {
				http.Error(w, "internal security error", http.StatusInternalServerError)
				return
			}

			csp := "default-src 'self'; " +
				"script-src 'nonce-" + nonce + "' 'strict-dynamic'; " +
				"style-src 'self' 'nonce-" + nonce + "'; " +
				"img-src 'self' data:; " +
				"connect-src 'self'; " +
				"object-src 'none'; " +
				"base-uri 'none'; " +
				"frame-ancestors 'none'; " +
				"form-action 'self'"

			h := w.Header()
			h.Set("Content-Security-Policy", csp)
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("X-Frame-Options", "DENY")
			h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
			h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
			h.Set("Cross-Origin-Opener-Policy", "same-origin")
			h.Set("Cross-Origin-Resource-Policy", "same-origin")
			if tlsEnabled || r.TLS != nil {
				h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
			}

			ctx := context.WithValue(r.Context(), ctxKeyNonce{}, nonce)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
