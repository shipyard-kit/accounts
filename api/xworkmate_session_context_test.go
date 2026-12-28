package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"account/internal/store"
)

func TestBuildXWorkmateSessionContextRolesAndCapabilities(t *testing.T) {
	t.Setenv("XWORKMATE_LLM_GATEWAY_PUBLIC_URL", "https://llm.svc.plus")
	// Populate secret-looking env vars to assert zero leakage into sessionContext.
	t.Setenv("LITELLM_MASTER_KEY", "sk-master-should-never-leak")
	t.Setenv("DATABASE_URL", "postgresql://user:supersecret@db.internal:5432/account")
	t.Setenv("R2_SECRET_ACCESS_KEY", "r2-secret-should-never-leak")

	profile := &store.XWorkmateProfile{
		TenantID:        "tenant-a",
		BridgeServerURL: "https://xworkmate-bridge.svc.plus",
	}

	cases := []struct {
		name            string
		edition         string
		userRole        string
		membershipRole  string
		canManageTenant bool
		wantRole        string
		wantLitellmMode string
	}{
		{
			name:            "platform root is admin",
			edition:         store.SharedPublicTenantEdition,
			userRole:        store.RoleRoot,
			membershipRole:  store.TenantMembershipRoleAdmin,
			canManageTenant: true,
			wantRole:        "admin",
			wantLitellmMode: "admin",
		},
		{
			name:            "platform admin is admin",
			edition:         store.SharedPublicTenantEdition,
			userRole:        store.RoleAdmin,
			membershipRole:  store.TenantMembershipRoleAdmin,
			canManageTenant: true,
			wantRole:        "admin",
			wantLitellmMode: "admin",
		},
		{
			name:            "platform operator is operator",
			edition:         store.SharedPublicTenantEdition,
			userRole:        store.RoleOperator,
			membershipRole:  store.TenantMembershipRoleUser,
			canManageTenant: false,
			wantRole:        "operator",
			wantLitellmMode: "admin",
		},
		{
			name:            "shared regular user is tenant readonly",
			edition:         store.SharedPublicTenantEdition,
			userRole:        store.RoleUser,
			membershipRole:  store.TenantMembershipRoleUser,
			canManageTenant: false,
			wantRole:        "tenant",
			wantLitellmMode: "tenant-readonly",
		},
		{
			name:            "private tenant admin user stays tenant readonly for platform gateway",
			edition:         "enterprise",
			userRole:        store.RoleUser,
			membershipRole:  store.TenantMembershipRoleAdmin,
			canManageTenant: true,
			wantRole:        "tenant",
			wantLitellmMode: "tenant-readonly",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			access := &xworkmateAccessContext{
				Tenant:          &store.Tenant{ID: "tenant-a", Name: "Tenant A", Edition: tc.edition},
				Domain:          "console.svc.plus",
				MembershipRole:  tc.membershipRole,
				ProfileScope:    store.XWorkmateProfileScopeTenantShared,
				CanManageTenant: tc.canManageTenant,
			}
			user := &store.User{ID: "user-42", Role: tc.userRole}

			resp := buildXWorkmateProfileResponse(access, user, profile, gin.H{"bridge": true, "vault": false})
			raw, err := json.Marshal(resp)
			if err != nil {
				t.Fatalf("marshal response: %v", err)
			}
			body := string(raw)
			for _, forbidden := range []string{
				"sk-master-should-never-leak",
				"supersecret",
				"r2-secret-should-never-leak",
				"LITELLM_MASTER_KEY",
				"DATABASE_URL",
			} {
				if strings.Contains(body, forbidden) {
					t.Fatalf("response unexpectedly leaked %q: %s", forbidden, body)
				}
			}

			ctx, ok := resp["sessionContext"].(gin.H)
			if !ok {
				t.Fatalf("expected sessionContext gin.H, got %#v", resp["sessionContext"])
			}
			if ctx["tenantId"] != "tenant-a" || ctx["userId"] != "user-42" {
				t.Fatalf("unexpected identity fields: %#v", ctx)
			}
			if ctx["role"] != tc.wantRole {
				t.Fatalf("role = %q, want %q", ctx["role"], tc.wantRole)
			}
			if ctx["bridgeServerUrl"] != "https://xworkmate-bridge.svc.plus" {
				t.Fatalf("bridgeServerUrl = %#v", ctx["bridgeServerUrl"])
			}
			if ctx["llmGatewayUrl"] != "https://llm.svc.plus" {
				t.Fatalf("llmGatewayUrl = %#v", ctx["llmGatewayUrl"])
			}
			if ctx["backupPrefix"] != "tenants/tenant-a/backups/" {
				t.Fatalf("backupPrefix = %#v", ctx["backupPrefix"])
			}
			if ctx["sessionSyncPrefix"] != "tenants/tenant-a/sessions/" {
				t.Fatalf("sessionSyncPrefix = %#v", ctx["sessionSyncPrefix"])
			}
			if ctx["memoryNamespace"] != "tenant:tenant-a:user:user-42" {
				t.Fatalf("memoryNamespace = %#v", ctx["memoryNamespace"])
			}
			if ctx["workspaceRootHint"] != "/mnt/xworkmate/tenants/tenant-a/workspaces" {
				t.Fatalf("workspaceRootHint = %#v", ctx["workspaceRootHint"])
			}
			caps, ok := ctx["capabilities"].(gin.H)
			if !ok {
				t.Fatalf("expected capabilities gin.H, got %#v", ctx["capabilities"])
			}
			if caps["litellmPanelMode"] != tc.wantLitellmMode {
				t.Fatalf("litellmPanelMode = %#v, want %q", caps["litellmPanelMode"], tc.wantLitellmMode)
			}
			if caps["mcpManagerNonAdminStdio"] != false {
				t.Fatalf("mcpManagerNonAdminStdio = %#v, want false", caps["mcpManagerNonAdminStdio"])
			}
			if caps["isolatedWorkspacesDesktopMode"] != "cloud-workspace-sync" {
				t.Fatalf("isolatedWorkspacesDesktopMode = %#v, want cloud-workspace-sync", caps["isolatedWorkspacesDesktopMode"])
			}
		})
	}
}
