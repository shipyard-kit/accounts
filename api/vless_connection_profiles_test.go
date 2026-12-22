package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"account/internal/agentproto"
	"account/internal/agentserver"
)

func TestAgentNodesAdvancedVlessProfilesAreOptInAndAccountScoped(t *testing.T) {
	const nodeAddress = "jp-xconnect-05.svc.plus"
	reader := stubAgentStatusReader{statuses: []agentserver.StatusSnapshot{{
		Agent:     agentserver.Identity{ID: "japan", Groups: []string{"resource:free"}},
		UpdatedAt: time.Now(),
		Report: agentproto.StatusReport{
			Role: "agent-proxy", Healthy: true,
			Xray: agentproto.XrayStatus{Running: true, Region: "jp", EntryPoint: nodeAddress},
		},
	}}}
	router, user, token := newAuthenticatedSyncHarness(t, WithAgentStatusReader(reader))
	otherRouter, _, otherToken := newAuthenticatedSyncHarness(t, WithAgentStatusReader(reader))
	reality := vlessConnectionProfile{
		Kind: "raw-reality-vision",
		URI: "vless://" + user.ProxyUUID +
			"@" + nodeAddress + ":443?security=reality&type=tcp&pbk=test&flow=xtls-rprx-vision",
	}
	xhttp := vlessConnectionProfile{
		Kind: "xhttp-encryption-vision",
		URI: "vless://" + user.ProxyUUID +
			"@" + nodeAddress + ":443?security=tls&type=xhttp&path=%2Fsplit&encryption=mlkem768x25519.native.0rtt.test&flow=xtls-rprx-vision",
	}
	plus := vlessConnectionProfile{
		Kind: xhttp.Kind,
		URI: strings.Replace(xhttp.URI, "mlkem768x25519.", "mlkem768x25519plus.", 1) +
			"&sni=jp-xconnect-05-encrypted.svc.plus&host=jp-xconnect-05-encrypted.svc.plus",
	}
	unknown := vlessConnectionProfile{
		Kind: xhttp.Kind,
		URI:  strings.Replace(xhttp.URI, "mlkem768x25519.", "mlkem768x25519extra.", 1),
	}
	wrongDestination := vlessConnectionProfile{
		Kind: reality.Kind,
		URI:  strings.Replace(reality.URI, nodeAddress, "other.example", 1),
	}
	file := filepath.Join(t.TempDir(), "profiles.json")
	writeProfiles := func(encrypted vlessConnectionProfile) {
		t.Helper()
		payload, err := json.Marshal(map[string]any{"nodes": map[string][]vlessConnectionProfile{
			nodeAddress:      {wrongDestination, reality, reality, unknown, encrypted},
			"closed.example": {reality},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, payload, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeProfiles(xhttp)
	t.Setenv("XRAY_CONNECTION_PROFILES_FILE", file)

	request := func(handler http.Handler, session, query string) VlessNode {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/agent-server/v1/nodes"+query, nil)
		req.Header.Set("Authorization", "Bearer "+session)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		var nodes []VlessNode
		if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &nodes) != nil || len(nodes) != 1 {
			t.Fatalf("expected one visible node, received status %d and %d nodes", recorder.Code, len(nodes))
		}
		return nodes[0]
	}
	assertStandard := func(node VlessNode) {
		t.Helper()
		uri, err := url.Parse(node.URISchemeXHTTP)
		if err != nil {
			t.Fatal(err)
		}
		query := uri.Query()
		if uri.Hostname() != nodeAddress || uri.Port() != "443" || query.Get("type") != "xhttp" ||
			query.Get("path") != "/split" || query.Get("security") != "tls" || query.Get("encryption") != "none" {
			t.Fatal("expected the standard XHTTP TLS profile")
		}
	}
	legacy := request(router, token, "")
	assertStandard(legacy)
	if len(legacy.ConnectionProfiles) != 0 {
		t.Fatal("old clients must not receive advanced profiles")
	}
	for _, encrypted := range []vlessConnectionProfile{xhttp, plus} {
		writeProfiles(encrypted)
		advanced := request(router, token, "?connection_profiles=1")
		if advanced.URISchemeXHTTP != legacy.URISchemeXHTTP ||
			len(advanced.ConnectionProfiles) != 2 || advanced.ConnectionProfiles[0] != reality ||
			advanced.ConnectionProfiles[1] != encrypted {
			t.Fatal("expected the standard profile and exactly the account's two eligible JP05 profiles")
		}
	}
	other := request(otherRouter, otherToken, "?connection_profiles=1")
	assertStandard(other)
	if len(other.ConnectionProfiles) != 0 {
		t.Fatal("advanced profiles crossed account boundaries")
	}
	nonJP05 := []VlessNode{{Address: "closed.example"}}
	attachVlessConnectionProfiles(nonJP05, user.ProxyUUID, file)
	if len(nonJP05[0].ConnectionProfiles) != 0 {
		t.Fatal("advanced profiles must not be advertised for non-JP05 nodes")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if withdrawn := request(router, token, "?connection_profiles=1"); len(withdrawn.ConnectionProfiles) != 0 ||
		withdrawn.URISchemeXHTTP != legacy.URISchemeXHTTP {
		t.Fatal("withdrawing the advanced profiles must retain the legacy profile")
	}
}
