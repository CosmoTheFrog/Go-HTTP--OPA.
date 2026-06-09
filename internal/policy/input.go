package policy

import "context"

type Input struct {
	Method string   `json:"method"`
	Path   string   `json:"path"`
	Roles  []string `json:"roles"`
}

type Authorizer interface {
	Allow(ctx context.Context, input Input) (bool, error)
}
