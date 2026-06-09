package api

import (
	"encoding/json"
	"net/http"

	"intelsy-opa-auth/internal/auth"
	"intelsy-opa-auth/internal/policy"

	"go.uber.org/zap"
)

type AuthzMiddleware struct {
	parser     auth.Parser
	authorizer policy.Authorizer
	logger     *zap.Logger
}

func NewAuthzMiddleware(parser auth.Parser, authorizer policy.Authorizer, logger *zap.Logger) AuthzMiddleware {
	if logger == nil {
		logger = zap.NewNop()
	}
	return AuthzMiddleware{parser: parser, authorizer: authorizer, logger: logger}
}

func (m AuthzMiddleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, err := m.parser.ParseBearer(r.Context(), r.Header.Get("Authorization"))
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing or invalid bearer token")
			return
		}

		allowed, err := m.authorizer.Allow(r.Context(), policy.Input{
			Method: r.Method,
			Path:   r.URL.Path,
			Roles:  principal.Roles,
		})
		if err != nil {
			m.logger.Error("authorize request", zap.Error(err))
			writeError(w, http.StatusInternalServerError, "policy_error", "authorization policy could not be evaluated")
			return
		}

		if !allowed {
			m.logger.Debug("request forbidden", zap.String("subject", principal.Subject), zap.Strings("roles", principal.Roles))
			writeError(w, http.StatusForbidden, "forbidden", "access denied: role reader is required for GET requests, or admin for any method")
			return
		}

		next.ServeHTTP(w, r)
	})
}

func writeError(w http.ResponseWriter, status int, code string, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(map[string]string{
		"error":   code,
		"message": message,
	}); err != nil {
		zap.L().Error("write error response", zap.Error(err), zap.Int("status", status), zap.String("code", code))
	}
}
