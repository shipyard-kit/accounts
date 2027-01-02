package api

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func (h *handler) getXWorkmateEcosystem(c *gin.Context) {
	c.Header("Cache-Control", "public, max-age=300")
	c.JSON(http.StatusOK, gin.H{
		"version": "1",
		"origins": gin.H{
			"accounts":     "https://accounts.svc.plus",
			"cloud":        "https://xworkmate-cloud.svc.plus",
			"console":      "https://console.svc.plus",
			"portal":       "https://www.svc.plus",
			"xconnect":     "https://xconnect.svc.plus",
			"xconnectZero": "https://xconnect-zero.svc.plus",
			"bridge":       "https://bridge.svc.plus",
		},
		"oauth": gin.H{
			"mobileClientId":              mobileOAuthClientXWorkmate,
			"mobileCallbackUniversalLink": xworkmateMobileUniversalLink,
			"mobileCallbackScheme":        xworkmateMobileCallbackScheme,
			"pkceMethod":                  "S256",
		},
		"capabilities": gin.H{
			"qrLogin":              true,
			"portalHandoff":        true,
			"mfaRecoveryCodeLogin": true,
			"mobileOAuth":          true,
			"appleNativeLogin":     true,
			"googleNativeLogin":    true,
			"oidcProvider":         true,
		},
	})
}
