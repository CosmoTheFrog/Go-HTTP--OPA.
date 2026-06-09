package app

import (
	"context"
	"net/http"

	"intelsy-opa-auth/internal/api"
	"intelsy-opa-auth/internal/auth"
	"intelsy-opa-auth/internal/config"
	"intelsy-opa-auth/internal/policy"

	"go.uber.org/zap"
)

type Server struct {
	handler http.Handler
}

func NewServer(cfg config.Config, logger *zap.Logger) (*Server, error) {
	jwtParser := auth.NewJWTParser(cfg.JWTSecret)
	authorizer, err := policy.NewOPAAuthorizer(context.Background(), cfg.PolicyPath, cfg.PolicyReloadInterval, logger)
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	authz := api.NewAuthzMiddleware(jwtParser, authorizer, logger)
	mux.Handle("GET /resource", authz.Wrap(api.ResourceHandler()))

	return &Server{handler: mux}, nil
}

func (s *Server) Handler() http.Handler {
	return s.handler
}
