package api

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestSetSessionCookieSecureFlag(t *testing.T) {
	gin.SetMode(gin.TestMode)

	cases := []struct {
		name           string
		directTLS      bool
		forwardedProto string
		wantSecure     bool
	}{
		{
			name:       "plain http without forwarded proto",
			wantSecure: false,
		},
		{
			name:       "direct tls without forwarded proto",
			directTLS:  true,
			wantSecure: true,
		},
		{
			name:           "x-forwarded-proto https",
			forwardedProto: "https",
			wantSecure:     true,
		},
		{
			name:           "x-forwarded-proto uppercase HTTPS",
			forwardedProto: "HTTPS",
			wantSecure:     true,
		},
		{
			name:           "x-forwarded-proto first hop https",
			forwardedProto: "https, http",
			wantSecure:     true,
		},
		{
			name:           "x-forwarded-proto first hop http",
			forwardedProto: "http, https",
			wantSecure:     false,
		},
		{
			name:           "direct tls wins over http forwarded proto",
			directTLS:      true,
			forwardedProto: "http",
			wantSecure:     true,
		},
	}

	h := &handler{}
	expiresAt := time.Now().Add(time.Hour)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			req := httptest.NewRequest(http.MethodPost, "http://accounts.svc.plus/api/auth/login", nil)
			if tc.directTLS {
				req.TLS = &tls.ConnectionState{}
			}
			if tc.forwardedProto != "" {
				req.Header.Set("X-Forwarded-Proto", tc.forwardedProto)
			}
			c.Request = req

			h.setSessionCookie(c, "tok-test", expiresAt)

			cookies := rec.Result().Cookies()
			var sessionCookie *http.Cookie
			for _, cookie := range cookies {
				if cookie.Name == sessionCookieName {
					sessionCookie = cookie
					break
				}
			}
			if sessionCookie == nil {
				t.Fatalf("expected %s cookie to be set", sessionCookieName)
			}
			if sessionCookie.Secure != tc.wantSecure {
				t.Fatalf("Secure = %v, want %v (Set-Cookie: %q)", sessionCookie.Secure, tc.wantSecure, rec.Header().Get("Set-Cookie"))
			}
			if !sessionCookie.HttpOnly {
				t.Fatalf("expected %s cookie to be HttpOnly", sessionCookieName)
			}
			if sessionCookie.SameSite != http.SameSiteLaxMode {
				t.Fatalf("SameSite = %v, want %v", sessionCookie.SameSite, http.SameSiteLaxMode)
			}
		})
	}
}
