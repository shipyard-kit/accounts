package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"account/internal/ofrep"
	"account/internal/store"
)

func TestOFREPRoutesAnonymousAndAuthenticatedSessions(t *testing.T) {
	gin.SetMode(gin.TestMode)
	st := store.NewMemoryStore()

	adminUser := &store.User{
		Name:          "Admin",
		Email:         "ofrep-admin@example.com",
		EmailVerified: true,
		Role:          store.RoleAdmin,
		Active:        true,
		CreatedAt:     time.Now().UTC(),
		UpdatedAt:     time.Now().UTC(),
	}
	if err := st.CreateUser(context.Background(), adminUser); err != nil {
		t.Fatalf("create admin user: %v", err)
	}
	tenantUser := &store.User{
		Name:          "Tenant",
		Email:         "ofrep-tenant@example.com",
		EmailVerified: true,
		Role:          store.RoleUser,
		Active:        true,
		CreatedAt:     time.Now().UTC(),
		UpdatedAt:     time.Now().UTC(),
	}
	if err := st.CreateUser(context.Background(), tenantUser); err != nil {
		t.Fatalf("create tenant user: %v", err)
	}

	adminTok := "tok-ofrep-admin-session"
	tenantTok := "tok-ofrep-tenant-session"
	exp := time.Now().Add(time.Hour)
	if err := st.CreateSession(context.Background(), adminTok, adminUser.ID, exp); err != nil {
		t.Fatalf("create admin session: %v", err)
	}
	if err := st.CreateSession(context.Background(), tenantTok, tenantUser.ID, exp); err != nil {
		t.Fatalf("create tenant session: %v", err)
	}

	router := gin.New()
	RegisterRoutes(router, WithStore(st), WithEmailVerification(false))

	// 1. Anonymous caller succeeds (200, never 401/302).
	anonReq := httptest.NewRequest(http.MethodPost, "/ofrep/v1/evaluate/flags/xworkmate-web-canary-cohort", bytes.NewBufferString(`{"context":{"role":"admin"}}`))
	anonReq.Header.Set("Content-Type", "application/json")
	anonRec := httptest.NewRecorder()
	router.ServeHTTP(anonRec, anonReq)
	if anonRec.Code != http.StatusOK {
		t.Fatalf("anonymous status = %d, body = %s", anonRec.Code, anonRec.Body.String())
	}
	var anonRes ofrep.EvaluationResult
	_ = json.Unmarshal(anonRec.Body.Bytes(), &anonRes)
	if anonRes.Value != "stable" {
		t.Fatalf("anonymous forged admin got %+v, want stable", anonRes)
	}

	// 2. Authenticated tenant via xc_session cookie gets stable (forged role ignored).
	tenReq := httptest.NewRequest(http.MethodPost, "/ofrep/v1/evaluate/flags/xworkmate-web-canary-cohort", bytes.NewBufferString(`{"context":{"role":"admin"}}`))
	tenReq.Header.Set("Content-Type", "application/json")
	tenReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: tenantTok})
	tenRec := httptest.NewRecorder()
	router.ServeHTTP(tenRec, tenReq)
	if tenRec.Code != http.StatusOK {
		t.Fatalf("tenant status = %d, body = %s", tenRec.Code, tenRec.Body.String())
	}
	var tenRes ofrep.EvaluationResult
	_ = json.Unmarshal(tenRec.Body.Bytes(), &tenRes)
	if tenRes.Value != "stable" {
		t.Fatalf("tenant forged admin got %+v, want stable", tenRes)
	}

	// 3. Authenticated admin via xc_session cookie gets canary.
	admReq := httptest.NewRequest(http.MethodPost, "/ofrep/v1/evaluate/flags/xworkmate-web-canary-cohort", bytes.NewBufferString(`{"context":{}}`))
	admReq.Header.Set("Content-Type", "application/json")
	admReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: adminTok})
	admRec := httptest.NewRecorder()
	router.ServeHTTP(admRec, admReq)
	if admRec.Code != http.StatusOK {
		t.Fatalf("admin status = %d, body = %s", admRec.Code, admRec.Body.String())
	}
	var admRes ofrep.EvaluationResult
	_ = json.Unmarshal(admRec.Body.Bytes(), &admRes)
	if admRes.Value != "canary" {
		t.Fatalf("admin got %+v, want canary", admRes)
	}

	// 4. Invalid cookie degrades cleanly to anonymous (200 stable, no 401).
	badReq := httptest.NewRequest(http.MethodPost, "/ofrep/v1/evaluate/flags/xworkmate-web-canary-cohort", bytes.NewBufferString(`{"context":{}}`))
	badReq.Header.Set("Content-Type", "application/json")
	badReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "expired-or-unknown"})
	badRec := httptest.NewRecorder()
	router.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusOK {
		t.Fatalf("invalid cookie status = %d, want 200 anonymous fallback", badRec.Code)
	}
}
