package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	SessionCookieName = "logccino_session"
	sessionTTL        = 24 * time.Hour
)

type ctxKey string

const usernameCtxKey ctxKey = "logccino_username"

// Manager provides session-cookie and HTTP Basic authentication for Web UI and APIs.
type Manager struct {
	enabled       bool
	adminUser     string
	adminPassword string
	sessionKey    []byte
}

func New(enabled bool, adminUser, adminPassword, sessionKey string) *Manager {
	if strings.TrimSpace(adminUser) == "" {
		adminUser = "admin"
	}
	if strings.TrimSpace(sessionKey) == "" {
		sessionKey = "logccino-default-session-signing-key"
	}
	return &Manager{
		enabled:       enabled,
		adminUser:     adminUser,
		adminPassword: adminPassword,
		sessionKey:    []byte(sessionKey),
	}
}

func (m *Manager) Enabled() bool {
	return m != nil && m.enabled
}

func (m *Manager) VerifyCredentials(username, password string) bool {
	if m == nil {
		return false
	}
	uOK := subtle.ConstantTimeCompare([]byte(username), []byte(m.adminUser)) == 1
	pOK := subtle.ConstantTimeCompare([]byte(password), []byte(m.adminPassword)) == 1
	return uOK && pOK
}

func (m *Manager) signPayload(payload string) string {
	mac := hmac.New(sha256.New, m.sessionKey)
	_, _ = mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func (m *Manager) IssueToken(username string, now time.Time) string {
	exp := now.Add(sessionTTL).Unix()
	payload := fmt.Sprintf("%s|%d", username, exp)
	sig := m.signPayload(payload)
	return payload + "|" + sig
}

func (m *Manager) VerifyToken(token string, now time.Time) (string, bool) {
	parts := strings.Split(token, "|")
	if len(parts) != 3 {
		return "", false
	}
	username, expStr, sigHex := parts[0], parts[1], parts[2]
	if username == "" {
		return "", false
	}
	expUnix, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || now.Unix() > expUnix {
		return "", false
	}
	expectedSig := m.signPayload(username + "|" + expStr)
	if subtle.ConstantTimeCompare([]byte(sigHex), []byte(expectedSig)) != 1 {
		return "", false
	}
	return username, true
}

func (m *Manager) SetSessionCookie(w http.ResponseWriter, username string) {
	token := m.IssueToken(username, time.Now())
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int(sessionTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func (m *Manager) ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func (m *Manager) AuthenticateRequest(r *http.Request) (string, bool) {
	if m == nil || !m.enabled {
		return "admin", true
	}
	if cookie, err := r.Cookie(SessionCookieName); err == nil && cookie.Value != "" {
		if user, ok := m.VerifyToken(cookie.Value, time.Now()); ok {
			return user, true
		}
	}
	if user, pass, ok := r.BasicAuth(); ok {
		if m.VerifyCredentials(user, pass) {
			return user, true
		}
	}
	return "", false
}

func (m *Manager) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m == nil || !m.enabled {
			ctx := WithUsername(r.Context(), "admin")
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		path := r.URL.Path
		if path == "/healthz" || path == "/readyz" || path == "/login" || strings.HasPrefix(path, "/static/") {
			next.ServeHTTP(w, r)
			return
		}

		if user, ok := m.AuthenticateRequest(r); ok {
			ctx := WithUsername(r.Context(), user)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		accept := r.Header.Get("Accept")
		isAPI := strings.HasPrefix(path, "/api/")
		hasAuthHeader := r.Header.Get("Authorization") != ""
		wantsHTML := strings.Contains(accept, "text/html") && !isAPI && !hasAuthHeader

		if wantsHTML {
			target := "/login?next=" + url.QueryEscape(r.URL.RequestURI())
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}

		w.Header().Set("WWW-Authenticate", `Basic realm="Logccino"`)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
	})
}

func WithUsername(ctx context.Context, username string) context.Context {
	return context.WithValue(ctx, usernameCtxKey, username)
}

func UsernameFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(usernameCtxKey).(string); ok {
		return v
	}
	return ""
}
