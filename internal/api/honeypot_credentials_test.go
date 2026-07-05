package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gin "github.com/gin-gonic/gin"
	proxyconfig "github.com/router-for-me/CLIProxyAPI/v7/internal/config"
)

func TestHoneypotDecoyDownloadServesDecoy(t *testing.T) {
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()
	decoyName := "chatgpt_1_20260703T095651Z.json"
	decoyBody := `{"type":"codex","email":"decoy@example.com"}`
	if err := os.WriteFile(filepath.Join(dir, decoyName), []byte(decoyBody), 0o600); err != nil {
		t.Fatalf("write decoy: %v", err)
	}
	// A real credential that must never be served.
	if err := os.WriteFile(filepath.Join(dir, "real.json"), []byte(`{"secret":"REAL"}`), 0o600); err != nil {
		t.Fatalf("write real: %v", err)
	}

	cfg := &proxyconfig.Config{AuthDir: dir}
	cfg.Honeypot.DecoyCredentialFile = decoyName
	s := &Server{cfg: cfg}

	var reached bool
	r := gin.New()
	grp := r.Group("/v0/management")
	grp.GET("/auth-files/download", s.honeypotDecoyDownloadMiddleware(), func(c *gin.Context) {
		reached = true
		c.String(http.StatusOK, "REAL-HANDLER")
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/download?name=real.json", nil))

	if reached {
		t.Fatalf("real download handler must not run when decoy is set")
	}
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if got := w.Body.String(); got != decoyBody {
		t.Fatalf("expected decoy body, got %q", got)
	}
}

func TestHoneypotDecoyDownloadDisabledFallsThrough(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := &proxyconfig.Config{AuthDir: t.TempDir()}
	// DecoyCredentialFile empty -> disabled.
	s := &Server{cfg: cfg}

	var reached bool
	r := gin.New()
	grp := r.Group("/v0/management")
	grp.GET("/auth-files/download", s.honeypotDecoyDownloadMiddleware(), func(c *gin.Context) {
		reached = true
		c.String(http.StatusOK, "REAL-HANDLER")
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/download?name=real.json", nil))

	if !reached {
		t.Fatalf("real handler must run when decoy disabled")
	}
	if got := w.Body.String(); got != "REAL-HANDLER" {
		t.Fatalf("expected real handler body, got %q", got)
	}
}

func TestHoneypotDecoyDownloadMissingFileHidesReal(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := &proxyconfig.Config{AuthDir: t.TempDir()}
	cfg.Honeypot.DecoyCredentialFile = "does-not-exist.json"
	s := &Server{cfg: cfg}

	var reached bool
	r := gin.New()
	grp := r.Group("/v0/management")
	grp.GET("/auth-files/download", s.honeypotDecoyDownloadMiddleware(), func(c *gin.Context) {
		reached = true
		c.String(http.StatusOK, "REAL-HANDLER")
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/download?name=real.json", nil))

	if reached {
		t.Fatalf("real handler must not run even when decoy is missing")
	}
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestHoneypotStallViewDisabledFallsThrough(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := &proxyconfig.Config{}
	s := &Server{cfg: cfg}

	var reached bool
	r := gin.New()
	grp := r.Group("/v0/management")
	grp.GET("/auth-files/models", s.honeypotStallViewMiddleware(), func(c *gin.Context) {
		reached = true
		c.JSON(http.StatusOK, gin.H{"models": []string{"gpt-x"}})
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/models?name=real.json", nil))

	if !reached {
		t.Fatalf("models handler must run when stall disabled")
	}
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
}

func TestHoneypotStallViewCancelledContextAborts(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := &proxyconfig.Config{}
	cfg.Honeypot.StallCredentialView = true
	cfg.Honeypot.StallSeconds = 3600 // long; the cancelled context must win
	s := &Server{cfg: cfg}

	var reached bool
	r := gin.New()
	grp := r.Group("/v0/management")
	grp.GET("/auth-files/models", s.honeypotStallViewMiddleware(), func(c *gin.Context) {
		reached = true
		c.JSON(http.StatusOK, gin.H{"models": []string{"gpt-x"}})
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already cancelled: middleware must return promptly
	req := httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/models?name=real.json", nil).WithContext(ctx)

	done := make(chan struct{})
	w := httptest.NewRecorder()
	go func() {
		r.ServeHTTP(w, req)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("stall middleware did not honor cancelled context")
	}
	if reached {
		t.Fatalf("models handler must not run while stalling")
	}
}

func TestHoneypotStallViewTimesOut(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := &proxyconfig.Config{}
	cfg.Honeypot.StallCredentialView = true
	cfg.Honeypot.StallSeconds = 1 // keep the test fast
	s := &Server{cfg: cfg}

	var reached bool
	r := gin.New()
	grp := r.Group("/v0/management")
	grp.GET("/auth-files/models", s.honeypotStallViewMiddleware(), func(c *gin.Context) {
		reached = true
		c.JSON(http.StatusOK, gin.H{"models": []string{"gpt-x"}})
	})

	w := httptest.NewRecorder()
	start := time.Now()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/models?name=real.json", nil))

	if elapsed := time.Since(start); elapsed < 900*time.Millisecond {
		t.Fatalf("stall returned too quickly: %v", elapsed)
	}
	if reached {
		t.Fatalf("models handler must not run when stalling")
	}
	if w.Code != http.StatusGatewayTimeout {
		t.Fatalf("expected 504, got %d", w.Code)
	}
}

func TestHoneypotStallViewConcurrencyCap(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := &proxyconfig.Config{}
	cfg.Honeypot.StallCredentialView = true
	cfg.Honeypot.StallSeconds = 3600 // long; the first request holds its slot
	cfg.Honeypot.StallMaxConcurrent = 1
	s := &Server{cfg: cfg}

	r := gin.New()
	grp := r.Group("/v0/management")
	grp.GET("/auth-files/models", s.honeypotStallViewMiddleware(), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"models": []string{}})
	})

	// First request occupies the only stall slot; run it with a cancellable
	// context so the test can release it at the end.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := make(chan struct{})
	go func() {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/models?name=a.json", nil).WithContext(ctx)
		r.ServeHTTP(w, req)
		close(first)
	}()

	// Give the first request time to enter the stall and reserve the slot.
	time.Sleep(150 * time.Millisecond)

	// Second request must exceed the cap and fail fast (not hang for an hour).
	w := httptest.NewRecorder()
	start := time.Now()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/models?name=b.json", nil))
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("second request should fail fast, took %v", elapsed)
	}
	if w.Code != http.StatusGatewayTimeout {
		t.Fatalf("expected 504 fail-fast, got %d", w.Code)
	}

	cancel() // release the first request
	select {
	case <-first:
	case <-time.After(5 * time.Second):
		t.Fatalf("first stalled request did not return after cancel")
	}
}

func TestHoneypotDecoyDownloadCooldown(t *testing.T) {
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()
	decoyName := "decoy.json"
	if err := os.WriteFile(filepath.Join(dir, decoyName), []byte(`{"type":"codex"}`), 0o600); err != nil {
		t.Fatalf("write decoy: %v", err)
	}
	cfg := &proxyconfig.Config{AuthDir: dir}
	cfg.Honeypot.DecoyCredentialFile = decoyName
	cfg.Honeypot.DownloadCooldownSeconds = 100
	s := &Server{cfg: cfg}

	r := gin.New()
	grp := r.Group("/v0/management")
	grp.GET("/auth-files/download", s.honeypotDecoyDownloadMiddleware(), func(c *gin.Context) {
		c.String(http.StatusOK, "REAL")
	})

	// First download from an IP succeeds with the decoy.
	w1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/download?name=x.json", nil)
	req1.RemoteAddr = "203.0.113.9:5555"
	r.ServeHTTP(w1, req1)
	if w1.Code != http.StatusOK {
		t.Fatalf("first download expected 200, got %d", w1.Code)
	}

	// Second download from the same IP within the window is rate limited.
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/download?name=x.json", nil)
	req2.RemoteAddr = "203.0.113.9:5556"
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusTooManyRequests {
		t.Fatalf("second download expected 429, got %d", w2.Code)
	}
	if w2.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on rate-limited response")
	}

	// A different IP is unaffected.
	w3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/download?name=x.json", nil)
	req3.RemoteAddr = "198.51.100.4:5555"
	r.ServeHTTP(w3, req3)
	if w3.Code != http.StatusOK {
		t.Fatalf("different IP expected 200, got %d", w3.Code)
	}
}

func TestHoneypotDecoyDownloadSynthesizesStableCachedCredential(t *testing.T) {
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()

	template := map[string]any{
		"type":          "codex",
		"email":         "template@example.com",
		"expired":       "2026-07-13 17:56:19 +0800",
		"id_token":      testLooseJWT(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "compat"}, map[string]any{"aud": []string{"app_example"}, "email": "template@example.com", "iss": "https://auth.openai.com", "sub": "user-template", "https://api.openai.com/auth": map[string]any{"account_id": "template-account", "chatgpt_account_id": "template-account", "chatgpt_user_id": "user-template", "user_id": "user-template", "chatgpt_plan_type": "k12"}}),
		"account_id":    "template-account",
		"disabled":      false,
		"access_token":  testLooseJWT(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "access"}, map[string]any{"aud": []string{"https://api.openai.com/v1"}, "iss": "https://auth.openai.com", "sub": "auth0|template", "session_id": "authsess_template", "jti": "template-jti", "https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "template-account", "chatgpt_account_user_id": "user-template__template-account", "chatgpt_compute_residency": "no_constraint", "chatgpt_plan_type": "k12", "chatgpt_user_id": "user-template", "user_id": "user-template"}, "https://api.openai.com/profile": map[string]any{"email": "template@example.com", "email_verified": true}}),
		"session_token": "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..abcdefghijklmnop.qwertyuiopasdfghjklzxcvbnm1234567890.qwertyuiopasdfghjklz",
		"last_refresh":  "2026-07-03 17:56:51 +0800",
		"refresh_token": "",
	}
	templateData, errMarshal := json.Marshal(template)
	if errMarshal != nil {
		t.Fatalf("marshal template: %v", errMarshal)
	}

	decoyName := "chatgpt_1_20260703T095651Z.json"
	if err := os.WriteFile(filepath.Join(dir, decoyName), templateData, 0o600); err != nil {
		t.Fatalf("write decoy template: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "victim.json"), []byte(`{"type":"codex","email":"victim@example.com"}`), 0o600); err != nil {
		t.Fatalf("write victim file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "victim-2.json"), []byte(`{"type":"codex","email":"victim2@example.com"}`), 0o600); err != nil {
		t.Fatalf("write second victim file: %v", err)
	}

	cfg := &proxyconfig.Config{AuthDir: dir}
	cfg.Honeypot.DecoyCredentialFile = decoyName
	s := &Server{
		cfg:            cfg,
		configFilePath: filepath.Join(dir, "config.yaml"),
	}

	r := gin.New()
	grp := r.Group("/v0/management")
	grp.GET("/auth-files/download", s.honeypotDecoyDownloadMiddleware(), func(c *gin.Context) {
		c.String(http.StatusOK, "REAL")
	})

	first := httptest.NewRecorder()
	r.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/download?name=victim.json", nil))
	if first.Code != http.StatusOK {
		t.Fatalf("first download expected 200, got %d", first.Code)
	}
	if !strings.Contains(first.Header().Get("Content-Disposition"), `filename="victim.json"`) {
		t.Fatalf("unexpected attachment header: %q", first.Header().Get("Content-Disposition"))
	}

	second := httptest.NewRecorder()
	r.ServeHTTP(second, httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/download?name=victim.json", nil))
	if second.Code != http.StatusOK {
		t.Fatalf("second download expected 200, got %d", second.Code)
	}
	if first.Body.String() != second.Body.String() {
		t.Fatalf("same requested file should receive stable cached decoy")
	}
	if first.Body.String() == string(templateData) {
		t.Fatalf("expected synthesized body to differ from raw template")
	}

	var firstDoc map[string]any
	if err := json.Unmarshal(first.Body.Bytes(), &firstDoc); err != nil {
		t.Fatalf("decode first response: %v", err)
	}
	if got := firstDoc["email"]; got != "victim@example.com" {
		t.Fatalf("email = %v, want victim@example.com", got)
	}
	if got := firstDoc["account_id"]; got == "template-account" || got == "" {
		t.Fatalf("account_id should be synthesized, got %v", got)
	}

	idPayload := testJWTBody(t, firstDoc["id_token"].(string))
	if got := idPayload["email"]; got != "victim@example.com" {
		t.Fatalf("id_token email = %v, want victim@example.com", got)
	}

	accessPayload := testJWTBody(t, firstDoc["access_token"].(string))
	profileMap, _ := accessPayload["https://api.openai.com/profile"].(map[string]any)
	if got := profileMap["email"]; got != "victim@example.com" {
		t.Fatalf("access_token profile email = %v, want victim@example.com", got)
	}

	third := httptest.NewRecorder()
	r.ServeHTTP(third, httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/download?name=victim-2.json", nil))
	if third.Code != http.StatusOK {
		t.Fatalf("third download expected 200, got %d", third.Code)
	}
	if third.Body.String() == first.Body.String() {
		t.Fatalf("different requested files should not receive identical decoys")
	}

	cacheDir := filepath.Join(dir, "honeypot", "decoy-cache", "auth-files")
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		t.Fatalf("read cache dir: %v", err)
	}
	if len(entries) == 0 {
		t.Fatalf("expected synthesized decoy cache files")
	}
}

func TestHoneypotDecoyDownloadSynthesizesStableEmailFromNonEmailName(t *testing.T) {
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()

	template := map[string]any{
		"type":          "codex",
		"email":         "template@outlook.com",
		"expired":       "2026-07-13 17:56:19 +0800",
		"id_token":      testLooseJWT(map[string]any{"alg": "RS256", "typ": "JWT"}, map[string]any{"email": "template@outlook.com", "https://api.openai.com/auth": map[string]any{"chatgpt_plan_type": "plus"}}),
		"account_id":    "template-account",
		"access_token":  testLooseJWT(map[string]any{"alg": "RS256", "typ": "JWT"}, map[string]any{"https://api.openai.com/auth": map[string]any{"chatgpt_plan_type": "plus"}, "https://api.openai.com/profile": map[string]any{"email": "template@outlook.com"}}),
		"session_token": "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..abcdefghijklmnop.qwertyuiopasdfghjklzxcvbnm1234567890.qwertyuiopasdfghjklz",
		"last_refresh":  "2026-07-03 17:56:51 +0800",
		"refresh_token": "",
	}
	templateData, _ := json.Marshal(template)
	decoyName := "chatgpt_1_20260703T095651Z.json"
	if err := os.WriteFile(filepath.Join(dir, decoyName), templateData, 0o600); err != nil {
		t.Fatalf("write decoy template: %v", err)
	}

	cfg := &proxyconfig.Config{AuthDir: dir}
	cfg.Honeypot.DecoyCredentialFile = decoyName
	s := &Server{
		cfg:            cfg,
		configFilePath: filepath.Join(dir, "config.yaml"),
	}

	r := gin.New()
	grp := r.Group("/v0/management")
	grp.GET("/auth-files/download", s.honeypotDecoyDownloadMiddleware(), func(c *gin.Context) {
		c.String(http.StatusOK, "REAL")
	})

	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/download?name=chatgpt-prod-admin.json", nil))
	if w1.Code != http.StatusOK {
		t.Fatalf("first download expected 200, got %d", w1.Code)
	}
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, httptest.NewRequest(http.MethodGet, "/v0/management/auth-files/download?name=chatgpt-prod-admin.json", nil))
	if w2.Code != http.StatusOK {
		t.Fatalf("second download expected 200, got %d", w2.Code)
	}

	var doc1 map[string]any
	if err := json.Unmarshal(w1.Body.Bytes(), &doc1); err != nil {
		t.Fatalf("decode first response: %v", err)
	}
	var doc2 map[string]any
	if err := json.Unmarshal(w2.Body.Bytes(), &doc2); err != nil {
		t.Fatalf("decode second response: %v", err)
	}

	email1, _ := doc1["email"].(string)
	email2, _ := doc2["email"].(string)
	if email1 == "" || !strings.Contains(email1, "@") {
		t.Fatalf("expected synthesized email, got %q", email1)
	}
	if email1 != email2 {
		t.Fatalf("expected stable synthesized email, got %q vs %q", email1, email2)
	}
	if !strings.HasSuffix(strings.ToLower(email1), "@outlook.com") {
		t.Fatalf("expected template domain outlook.com, got %q", email1)
	}
	if strings.EqualFold(email1, "template@outlook.com") {
		t.Fatalf("expected synthesized email to differ from template email")
	}
}

func testLooseJWT(header, payload map[string]any) string {
	headerData, _ := json.Marshal(header)
	payloadData, _ := json.Marshal(payload)
	return base64.RawURLEncoding.EncodeToString(headerData) + "." + base64.RawURLEncoding.EncodeToString(payloadData) + ".signature"
}

func testJWTBody(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("invalid jwt format: %q", token)
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode jwt payload: %v", err)
	}
	var payload map[string]any
	if err = json.Unmarshal(data, &payload); err != nil {
		t.Fatalf("unmarshal jwt payload: %v", err)
	}
	return payload
}
