package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSessionTokenAndMiddleware(t *testing.T) {
	mgr := New(true, "admin", "s3cr3t!", "signing-key-32chars")

	// Token round-trip & expiry check
	now := time.Now()
	tok := mgr.IssueToken("admin", now)
	user, ok := mgr.VerifyToken(tok, now.Add(time.Hour))
	if !ok || user != "admin" {
		t.Fatalf("expected valid token for admin, got ok=%v user=%q", ok, user)
	}
	if _, ok := mgr.VerifyToken(tok, now.Add(25*time.Hour)); ok {
		t.Fatalf("expected expired token to fail")
	}
	if _, ok := mgr.VerifyToken(tok+"tamper", now); ok {
		t.Fatalf("expected tampered token to fail")
	}

	protected := mgr.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("user=" + UsernameFromContext(r.Context())))
	}))

	// 1. Public allowlist routes
	for _, pub := range []string{"/healthz", "/readyz", "/login", "/static/app.css"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, pub, nil)
		protected.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("public route %s expected 200, got %d", pub, rec.Code)
		}
	}

	// 2. Unauthenticated API request -> 401
	recAPI := httptest.NewRecorder()
	reqAPI := httptest.NewRequest(http.MethodGet, "/api/metrics", nil)
	protected.ServeHTTP(recAPI, reqAPI)
	if recAPI.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauth /api/metrics, got %d", recAPI.Code)
	}

	// 3. Unauthenticated browser request -> 303 redirect to /login?next=...
	recWeb := httptest.NewRecorder()
	reqWeb := httptest.NewRequest(http.MethodGet, "/drift", nil)
	reqWeb.Header.Set("Accept", "text/html,application/xhtml+xml")
	protected.ServeHTTP(recWeb, reqWeb)
	if recWeb.Code != http.StatusSeeOther || !strings.HasPrefix(recWeb.Header().Get("Location"), "/login?next=%2Fdrift") {
		t.Fatalf("expected 303 redirect to /login?next=%%2Fdrift, got %d location=%q", recWeb.Code, recWeb.Header().Get("Location"))
	}

	// 4. Valid Basic Auth -> 200 + username in context
	recBasic := httptest.NewRecorder()
	reqBasic := httptest.NewRequest(http.MethodGet, "/api/metrics", nil)
	reqBasic.SetBasicAuth("admin", "s3cr3t!")
	protected.ServeHTTP(recBasic, reqBasic)
	if recBasic.Code != http.StatusOK || recBasic.Body.String() != "user=admin" {
		t.Fatalf("expected 200 user=admin with basic auth, got %d %q", recBasic.Code, recBasic.Body.String())
	}

	// 5. Valid Cookie Auth -> 200
	recCookieSet := httptest.NewRecorder()
	mgr.SetSessionCookie(recCookieSet, "admin")
	cookies := recCookieSet.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie to be set")
	}
	recCookie := httptest.NewRecorder()
	reqCookie := httptest.NewRequest(http.MethodGet, "/tickets", nil)
	reqCookie.AddCookie(cookies[0])
	protected.ServeHTTP(recCookie, reqCookie)
	if recCookie.Code != http.StatusOK || recCookie.Body.String() != "user=admin" {
		t.Fatalf("expected 200 user=admin with session cookie, got %d %q", recCookie.Code, recCookie.Body.String())
	}
}
