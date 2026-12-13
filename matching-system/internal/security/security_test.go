package security

import (
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testMasterKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestCryptoAESGCM_AADAndTamperProtection(t *testing.T) {
	kr, err := NewKeyRing(testMasterKey(t))
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	aad := "user:u-123:email"
	plain := "alice@example.com"
	ct, err := kr.EncryptField(aad, plain)
	if err != nil {
		t.Fatalf("EncryptField: %v", err)
	}
	if strings.Contains(string(ct), plain) {
		t.Fatal("ciphertext leaked plaintext")
	}

	got, err := kr.DecryptField(aad, ct)
	if err != nil || got != plain {
		t.Fatalf("DecryptField got=%q err=%v", got, err)
	}

	// Cross-row ciphertext transplantation must fail due to AAD mismatch
	if _, err := kr.DecryptField("user:u-999:email", ct); err == nil {
		t.Fatal("expected AAD mismatch to fail decryption")
	}

	// Tampered ciphertext byte must fail GCM authentication
	tampered := append([]byte(nil), ct...)
	tampered[len(tampered)-1] ^= 0xFF
	if _, err := kr.DecryptField(aad, tampered); err == nil {
		t.Fatal("expected tampered ciphertext to fail authentication")
	}

	// BlindIndex is deterministic and case-insensitive
	if kr.BlindIndex("Alice@Example.com ") != kr.BlindIndex("alice@example.com") {
		t.Fatal("blind index mismatch on normalized email")
	}
}

func TestArgon2idPasswordHashing(t *testing.T) {
	hash, err := HashPassword("CorrectHorseBatteryStaple!")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !VerifyPassword("CorrectHorseBatteryStaple!", hash) {
		t.Fatal("VerifyPassword failed for valid password")
	}
	if VerifyPassword("WrongPassword123", hash) {
		t.Fatal("VerifyPassword succeeded for wrong password")
	}
}

func TestCSRFProtection(t *testing.T) {
	p := NewCSRFProtector(testMasterKey(t), false, []string{"https://app.example.com"})

	rec := httptest.NewRecorder()
	tok, err := p.IssueToken(rec, "sess-1")
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 cookie, got %d", len(cookies))
	}

	// Valid same-origin request with matching cookie + header + session
	req := httptest.NewRequest(http.MethodPost, "/api/v1/match/enqueue", nil)
	req.Host = "app.example.com"
	req.Header.Set("Origin", "https://app.example.com")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set(CSRFHeaderName, tok)
	req.AddCookie(cookies[0])
	if err := p.ValidateRequest(req, "sess-1"); err != nil {
		t.Fatalf("expected valid CSRF request, got: %v", err)
	}

	// Session fixation / token reuse under another session must fail
	if err := p.ValidateRequest(req, "sess-other"); err == nil {
		t.Fatal("expected session mismatch to fail CSRF validation")
	}

	// Cross-site Sec-Fetch-Site must be blocked
	crossReq := httptest.NewRequest(http.MethodPost, "/api/v1/match/enqueue", nil)
	crossReq.Header.Set("Sec-Fetch-Site", "cross-site")
	crossReq.Header.Set(CSRFHeaderName, tok)
	crossReq.AddCookie(cookies[0])
	if err := p.ValidateRequest(crossReq, "sess-1"); err == nil {
		t.Fatal("expected cross-site request to be blocked")
	}
}

func TestPathTraversalDefense_WithOSRootAndSymlinks(t *testing.T) {
	baseDir := t.TempDir()
	outsideFile := filepath.Join(t.TempDir(), "secret.png")
	pngHeader := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D}
	if err := os.WriteFile(outsideFile, pngHeader, 0o600); err != nil {
		t.Fatal(err)
	}

	// Plant a malicious symlink inside baseDir pointing outside
	if err := os.Symlink(outsideFile, filepath.Join(baseDir, "escape.png")); err != nil {
		t.Fatal(err)
	}

	st, err := NewSafeStorage(baseDir)
	if err != nil {
		t.Fatalf("NewSafeStorage: %v", err)
	}
	defer st.Close()

	// Symlink escape must be blocked by os.Root
	if _, _, err := st.OpenAvatar("escape.png"); err == nil {
		t.Fatal("expected os.Root to block symlink escape outside root")
	}

	// Traversal payloads must be rejected
	payloads := []string{
		"../secret.png",
		`..\..\etc\passwd`,
		"%2e%2e%2fsecret.png",
		"avatar.png\x00.jpg",
		"/etc/passwd",
		".hidden.png",
		"bad.exe",
	}
	for _, p := range payloads {
		if _, _, err := st.OpenAvatar(p); err == nil {
			t.Fatalf("expected path traversal payload %q to be rejected", p)
		}
	}

	// Valid PNG upload & read works
	key, mimeType, err := st.SaveAvatar(pngHeader)
	if err != nil || mimeType != "image/png" {
		t.Fatalf("SaveAvatar failed: key=%q mime=%q err=%v", key, mimeType, err)
	}
	readBack, _, err := st.OpenAvatar(key)
	if err != nil || len(readBack) != len(pngHeader) {
		t.Fatalf("OpenAvatar failed: err=%v", err)
	}
}

func TestSQLiAndXSSGuards(t *testing.T) {
	if _, err := ValidateUsername("admin' OR 1=1--"); err == nil {
		t.Fatal("expected SQLi username to be rejected")
	}
	if _, err := ValidateSafeText("<script>alert(1)</script>", 200); err == nil {
		t.Fatal("expected XSS script tag to be rejected")
	}
	if _, err := ValidateSafeText(`<img src=x onerror=alert(1)>`, 200); err == nil {
		t.Fatal("expected XSS event handler to be rejected")
	}
	if _, err := AllowedSortColumn("created_at; DROP TABLE users--", map[string]string{"created_at_desc": "created_at DESC"}); err == nil {
		t.Fatal("expected disallowed sort column to be rejected")
	}

	rec := httptest.NewRecorder()
	WriteJSON(rec, http.StatusOK, map[string]string{"msg": "<script>alert(1)</script>"})
	body := rec.Body.String()
	if strings.Contains(body, "<script>") {
		t.Fatalf("expected WriteJSON to HTML-escape <script>, got: %s", body)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing nosniff header")
	}
}
