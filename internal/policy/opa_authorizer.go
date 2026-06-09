package policy

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/open-policy-agent/opa/rego"
	"go.uber.org/zap"
)

const query = "decision = data.http.authz.allow"

type OPAAuthorizer struct {
	path           string
	reloadInterval time.Duration
	logger         *zap.Logger

	mu       sync.RWMutex
	prepared rego.PreparedEvalQuery
	modTime  time.Time
	lastLoad time.Time
}

func NewOPAAuthorizer(ctx context.Context, path string, reloadInterval time.Duration, logger *zap.Logger) (*OPAAuthorizer, error) {
	if logger == nil {
		logger = zap.NewNop()
	}
	if reloadInterval <= 0 {
		reloadInterval = time.Second
	}

	authorizer := &OPAAuthorizer{
		path:           path,
		reloadInterval: reloadInterval,
		logger:         logger,
	}
	if err := authorizer.reload(ctx); err != nil {
		return nil, err
	}
	return authorizer, nil
}

func (a *OPAAuthorizer) Allow(ctx context.Context, input Input) (bool, error) {
	if err := a.reloadIfChanged(ctx); err != nil {
		return false, err
	}

	a.mu.RLock()
	prepared := a.prepared
	a.mu.RUnlock()

	result, err := prepared.Eval(ctx, rego.EvalInput(map[string]any{
		"method": input.Method,
		"path":   input.Path,
		"roles":  input.Roles,
	}))
	if err != nil {
		return false, err
	}
	if len(result) == 0 {
		return false, nil
	}

	allowed, ok := result[0].Bindings["decision"].(bool)
	if !ok {
		return false, fmt.Errorf("policy decision %q must be boolean", query)
	}
	return allowed, nil
}

func (a *OPAAuthorizer) reloadIfChanged(ctx context.Context) error {
	a.mu.RLock()
	shouldCheck := time.Since(a.lastLoad) >= a.reloadInterval
	a.mu.RUnlock()
	if !shouldCheck {
		return nil
	}

	stat, err := os.Stat(a.path)
	if err != nil {
		return err
	}

	a.mu.RLock()
	changed := stat.ModTime().After(a.modTime)
	a.mu.RUnlock()
	if !changed {
		a.mu.Lock()
		a.lastLoad = time.Now()
		a.mu.Unlock()
		return nil
	}

	return a.reload(ctx)
}

func (a *OPAAuthorizer) reload(ctx context.Context) error {
	policyBytes, err := os.ReadFile(a.path)
	if err != nil {
		return fmt.Errorf("read policy: %w", err)
	}

	stat, err := os.Stat(a.path)
	if err != nil {
		return fmt.Errorf("stat policy: %w", err)
	}

	prepared, err := rego.New(
		rego.Query(query),
		rego.Module("authz.rego", string(policyBytes)),
	).PrepareForEval(ctx)
	if err != nil {
		return fmt.Errorf("prepare policy: %w", err)
	}

	a.mu.Lock()
	a.prepared = prepared
	a.modTime = stat.ModTime()
	a.lastLoad = time.Now()
	a.mu.Unlock()

	a.logger.Info("policy prepared", zap.String("path", a.path))
	return nil
}
