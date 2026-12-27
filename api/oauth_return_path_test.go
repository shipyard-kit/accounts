package api

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestOAuthReturnPath(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{name: "relative path", input: "/panel", want: "/panel"},
		{name: "relative path with query", input: "/ai-workspace?tab=files#top", want: "/ai-workspace?tab=files#top"},
		{name: "protocol-relative rejected", input: "//evil.com/path", want: ""},
		{name: "backslash rejected", input: `/panel\evil`, want: ""},
		{name: "control char rejected", input: "/panel\x00evil", want: ""},
		{name: "allowed remote desktop origin root", input: "https://xworkmate-remote-desktop.svc.plus", want: "https://xworkmate-remote-desktop.svc.plus"},
		{name: "allowed remote desktop origin with path and query", input: "https://xworkmate-remote-desktop.svc.plus/ai-workspace?tab=shell#main", want: "https://xworkmate-remote-desktop.svc.plus/ai-workspace?tab=shell#main"},
		{name: "allowed remote desktop origin uppercased normalized", input: "HTTPS://XWORKMATE-REMOTE-DESKTOP.SVC.PLUS/ai-workspace", want: "https://xworkmate-remote-desktop.svc.plus/ai-workspace"},
		{name: "http remote desktop rejected", input: "http://xworkmate-remote-desktop.svc.plus/ai-workspace", want: ""},
		{name: "evil suffix spoof rejected", input: "https://xworkmate-remote-desktop.svc.plus.evil.com/ai-workspace", want: ""},
		{name: "embedded credentials rejected", input: "https://user:pass@xworkmate-remote-desktop.svc.plus/ai-workspace", want: ""},
		{name: "arbitrary external origin rejected", input: "https://evil.com/ai-workspace", want: ""},
		{name: "port mismatch rejected", input: "https://xworkmate-remote-desktop.svc.plus:8443/ai-workspace", want: ""},
		{name: "double slash path rejected", input: "https://xworkmate-remote-desktop.svc.plus//evil.com", want: ""},
		{name: "backslash in absolute url rejected", input: `https://xworkmate-remote-desktop.svc.plus/\evil`, want: ""},
		{name: "whitespace in absolute url rejected", input: "https://xworkmate-remote-desktop.svc.plus/ai workspace", want: ""},
		{name: "control char in absolute url rejected", input: "https://xworkmate-remote-desktop.svc.plus/ai\x7f", want: ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := oauthReturnPath(tc.input); got != tc.want {
				t.Fatalf("oauthReturnPath(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestRedirectOAuthLinkResult(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("relative return path prefixes intent frontend", func(t *testing.T) {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodGet, "https://accounts.svc.plus/api/auth/oauth/callback/google", nil)

		redirectOAuthLinkResult(c, oauthIntent{
			Frontend: "https://console.svc.plus",
			ReturnTo: "/panel?tab=security",
		}, url.Values{"oauth_linked": {"google"}})

		loc := rec.Header().Get("Location")
		want := "https://console.svc.plus/panel?oauth_linked=google&tab=security"
		if loc != want {
			t.Fatalf("Location = %q, want %q", loc, want)
		}
	})

	t.Run("absolute return url does not prefix intent frontend", func(t *testing.T) {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodGet, "https://accounts.svc.plus/api/auth/oauth/callback/google", nil)

		redirectOAuthLinkResult(c, oauthIntent{
			Frontend: "https://console.svc.plus",
			ReturnTo: "https://xworkmate-remote-desktop.svc.plus/ai-workspace?tab=settings",
		}, url.Values{"oauth_linked": {"google"}})

		loc := rec.Header().Get("Location")
		want := "https://xworkmate-remote-desktop.svc.plus/ai-workspace?oauth_linked=google&tab=settings"
		if loc != want {
			t.Fatalf("Location = %q, want %q", loc, want)
		}
	})
}
