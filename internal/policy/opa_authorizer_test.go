package policy_test

import (
	"context"
	"testing"
	"time"

	"intelsy-opa-auth/internal/policy"

	"go.uber.org/zap"
)

func TestOPAAuthorizerUsesRegoPolicy(t *testing.T) {
	authorizer, err := policy.NewOPAAuthorizer(context.Background(), "../../policies/authz.rego", time.Second, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		input policy.Input
		want  bool
	}{
		{
			name:  "reader can get resource",
			input: policy.Input{Method: "GET", Path: "/resource", Roles: []string{"reader"}},
			want:  true,
		},
		{
			name:  "admin can use any method",
			input: policy.Input{Method: "DELETE", Path: "/resource", Roles: []string{"admin"}},
			want:  true,
		},
		{
			name:  "writer cannot get resource",
			input: policy.Input{Method: "GET", Path: "/resource", Roles: []string{"writer"}},
			want:  false,
		},
		{
			name:  "reader cannot post resource",
			input: policy.Input{Method: "POST", Path: "/resource", Roles: []string{"reader"}},
			want:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := authorizer.Allow(context.Background(), tt.input)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("expected allow=%v, got %v", tt.want, got)
			}
		})
	}
}
