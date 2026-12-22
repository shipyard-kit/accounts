package api

import (
	"io"
	"net/url"
	"os"
	"strings"
)

const (
	maxVlessConnectionProfileBytes = 1 << 20
	vlessConnectionProfileHost     = "jp-xconnect-05.svc.plus"
)

type vlessConnectionProfile struct {
	Kind string `json:"kind"`
	URI  string `json:"uri"`
}

// The operator-supplied file lists URIs for credentials already provisioned
// on each advertised entrance. Project it only onto nodes the account can
// use; this does not grant edge access or issue credentials.
func attachVlessConnectionProfiles(nodes []VlessNode, proxyUUID, filePath string) {
	if len(nodes) == 0 || proxyUUID == "" || filePath == "" {
		return
	}
	file, err := os.Open(filePath)
	if err != nil {
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxVlessConnectionProfileBytes+1))
	if err != nil || len(data) > maxVlessConnectionProfileBytes {
		return
	}
	var document struct {
		Nodes map[string][]vlessConnectionProfile `json:"nodes"`
	}
	if decodeManagedObject(data, &document) != nil {
		return
	}
	for i := range nodes {
		node := &nodes[i]
		if !strings.EqualFold(strings.TrimSpace(node.Address), vlessConnectionProfileHost) {
			continue
		}
		seen := make(map[string]bool, 2)
		for _, profile := range document.Nodes[node.Address] {
			if !seen[profile.Kind] && profile.matches(proxyUUID) {
				node.ConnectionProfiles = append(node.ConnectionProfiles, profile)
				seen[profile.Kind] = true
			}
		}
	}
}

func (profile vlessConnectionProfile) matches(proxyUUID string) bool {
	uri, err := url.Parse(profile.URI)
	if err != nil || uri.Scheme != "vless" || !strings.EqualFold(uri.Hostname(), vlessConnectionProfileHost) || uri.Port() != "443" ||
		uri.User == nil || uri.User.Username() != proxyUUID {
		return false
	}
	if _, hasPassword := uri.User.Password(); hasPassword {
		return false
	}
	query, err := url.ParseQuery(uri.RawQuery)
	if err != nil || query.Get("flow") != "xtls-rprx-vision" {
		return false
	}
	switch profile.Kind {
	case "raw-reality-vision":
		network := query.Get("type")
		return (network == "raw" || network == "tcp") && query.Get("security") == "reality" &&
			query.Get("pbk") != ""
	case "xhttp-encryption-vision":
		return query.Get("type") == "xhttp" && query.Get("security") == "tls" &&
			query.Get("path") == "/split" &&
			(strings.HasPrefix(query.Get("encryption"), "mlkem768x25519.") ||
				strings.HasPrefix(query.Get("encryption"), "mlkem768x25519plus."))
	default:
		return false
	}
}
