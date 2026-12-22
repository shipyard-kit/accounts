package api

import (
	"github.com/gin-gonic/gin"
)

const managedTeamMarker = "enrollment:team"

func managedTeam(groups []string) bool {
	for _, g := range groups {
		if g == managedTeamMarker {
			return true
		}
	}
	return false
}

func (h *handler) adminListTeamAgents(c *gin.Context) {
	if _, ok := h.requireAdminPermission(c, permissionAdminAgentsStatus); !ok {
		return
	}
	respondNetworkTeamsRetired(c)
}

func (h *handler) adminDecideTeamAgent(c *gin.Context) {
	if _, ok := h.requireAdminPermission(c, permissionAdminSettingsWrite); !ok {
		return
	}
	respondNetworkTeamsRetired(c)
}
