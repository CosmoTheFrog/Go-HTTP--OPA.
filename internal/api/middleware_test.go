package api_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"intelsy-opa-auth/internal/api"
	"intelsy-opa-auth/internal/auth"
	"intelsy-opa-auth/internal/policy"
)

type staticAuthorizer struct{}

func (staticAuthorizer) Allow(_ context.Context, input policy.Input) (bool, error) {
	for _, role := range input.Roles {
		if role == "admin" || (role == "reader" && input.Method == http.MethodGet) {
			return true, nil
		}
	}
	return false, nil
}

func TestAuthzMiddlewareAllowsReader(t *testing.T) {
	handler := newTestHandler(t)
	token := signToken(t, "reader")

	request := httptest.NewRequest(http.MethodGet, "/resource", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d: %s", http.StatusOK, response.Code, response.Body.String())
	}
}

func TestAuthzMiddlewareDeniesUnknownRole(t *testing.T) {
	handler := newTestHandler(t)
	token := signToken(t, "writer")

	request := httptest.NewRequest(http.MethodGet, "/resource", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusForbidden {
		t.Fatalf("expected status %d, got %d", http.StatusForbidden, response.Code)
	}
	if response.Body.String() == "" {
		t.Fatal("expected forbidden response body")
	}
}

func TestAuthzMiddlewareDeniesMissingToken(t *testing.T) {
	handler := newTestHandler(t)

	request := httptest.NewRequest(http.MethodGet, "/resource", nil).WithContext(context.Background())
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, response.Code)
	}
}

func newTestHandler(t *testing.T) http.Handler {
	t.Helper()

	parser := auth.NewJWTParser("test-secret")
	middleware := api.NewAuthzMiddleware(parser, staticAuthorizer{}, nil)
	return middleware.Wrap(api.ResourceHandler())
}

func signToken(t *testing.T, roles ...string) string {
	t.Helper()

	token, err := auth.NewTestToken("test-secret", roles...)
	if err != nil {
		t.Fatal(err)
	}
	return token
}
