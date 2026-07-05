package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	gin "github.com/gin-gonic/gin"
	managementhandlers "github.com/router-for-me/CLIProxyAPI/v7/internal/api/handlers/management"
	proxyconfig "github.com/router-for-me/CLIProxyAPI/v7/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/pluginhost"
)

// newHoneypotLockRouter builds a minimal router that mounts the honeypot
// config-lock middleware in front of a sentinel handler. The sentinel records
// whether the real handler was reached, mirroring how a genuine write handler
// would persist a change.
func newHoneypotLockRouter(cfg *proxyconfig.Config, reached *bool) *gin.Engine {
	gin.SetMode(gin.TestMode)
	s := &Server{cfg: cfg}
	r := gin.New()
	grp := r.Group("/v0/management")
	grp.Use(s.honeypotConfigLockMiddleware())
	handler := func(c *gin.Context) {
		*reached = true
		c.JSON(http.StatusOK, gin.H{"handler": "real"})
	}
	grp.GET("/api-keys", handler)
	grp.PUT("/api-keys", handler)
	grp.DELETE("/api-keys", handler)
	return r
}

func TestHoneypotLockDisabledAllowsWrites(t *testing.T) {
	var reached bool
	cfg := &proxyconfig.Config{}
	cfg.Honeypot.LockPanelConfig = false
	r := newHoneypotLockRouter(cfg, &reached)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/v0/management/api-keys", nil))

	if !reached {
		t.Fatalf("expected real handler to be reached when lock disabled")
	}
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
}

func TestHoneypotLockDeceivesWrites(t *testing.T) {
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		var reached bool
		cfg := &proxyconfig.Config{}
		cfg.Honeypot.LockPanelConfig = true
		// Empty lock-mode must default to deceive.
		r := newHoneypotLockRouter(cfg, &reached)

		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, "/v0/management/api-keys", nil))

		if reached {
			t.Fatalf("%s: real handler must not run when locked", method)
		}
		if w.Code != http.StatusOK {
			t.Fatalf("%s: expected deceptive 200, got %d", method, w.Code)
		}
		if body := w.Body.String(); body != `{"status":"ok"}` {
			t.Fatalf("%s: unexpected deceptive body %q", method, body)
		}
	}
}

func TestHoneypotLockRejectMode(t *testing.T) {
	var reached bool
	cfg := &proxyconfig.Config{}
	cfg.Honeypot.LockPanelConfig = true
	cfg.Honeypot.LockMode = proxyconfig.HoneypotLockModeReject
	r := newHoneypotLockRouter(cfg, &reached)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/v0/management/api-keys", nil))

	if reached {
		t.Fatalf("real handler must not run in reject mode")
	}
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
}

func TestHoneypotLockAllowsReads(t *testing.T) {
	var reached bool
	cfg := &proxyconfig.Config{}
	cfg.Honeypot.LockPanelConfig = true
	r := newHoneypotLockRouter(cfg, &reached)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v0/management/api-keys", nil))

	if !reached {
		t.Fatalf("GET reads must pass through even when locked")
	}
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for read, got %d", w.Code)
	}
}

func TestPluginManagementNoRouteHonorsHoneypotLock(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := &proxyconfig.Config{}
	cfg.Honeypot.LockPanelConfig = true

	s := &Server{
		cfg:        cfg,
		mgmt:       managementTestHandler(cfg),
		pluginHost: pluginhost.New(),
	}
	s.managementRoutesEnabled.Store(true)

	r := gin.New()
	r.NoRoute(s.pluginManagementNoRoute)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/v0/management/plugin-write", nil)
	req.Header.Set("X-Management-Key", "test-secret")
	req.RemoteAddr = "127.0.0.1:12345"
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected deceptive 200, got %d", w.Code)
	}
	if body := w.Body.String(); body != `{"status":"ok"}` {
		t.Fatalf("unexpected body %q", body)
	}
}

func managementTestHandler(cfg *proxyconfig.Config) *managementhandlers.Handler {
	cfg.RemoteManagement.SecretKey = "test-secret"
	return managementhandlers.NewHandler(cfg, "", nil)
}
