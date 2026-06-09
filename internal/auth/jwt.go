package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/golang-jwt/jwt/v5"

	"intelsy-opa-auth/internal/domain"
)

type Principal struct {
	Subject string
	Roles   []string
}

type Parser interface {
	ParseBearer(ctx context.Context, authorizationHeader string) (Principal, error)
}

type JWTParser struct {
	secret []byte
}

func NewJWTParser(secret string) *JWTParser {
	return &JWTParser{secret: []byte(secret)}
}

func (p *JWTParser) ParseBearer(_ context.Context, authorizationHeader string) (Principal, error) {
	const prefix = "Bearer "
	if !strings.HasPrefix(authorizationHeader, prefix) {
		return Principal{}, domain.ErrUnauthenticated
	}

	rawToken := strings.TrimSpace(strings.TrimPrefix(authorizationHeader, prefix))
	if rawToken == "" {
		return Principal{}, domain.ErrUnauthenticated
	}

	claims := jwt.MapClaims{}
	token, err := jwt.ParseWithClaims(rawToken, claims, func(token *jwt.Token) (any, error) {
		if token.Method.Alg() != jwt.SigningMethodHS256.Alg() {
			return nil, fmt.Errorf("unexpected signing method: %s", token.Method.Alg())
		}
		return p.secret, nil
	})
	if err != nil || !token.Valid {
		return Principal{}, domain.ErrUnauthenticated
	}

	return Principal{
		Subject: subjectFromClaims(claims),
		Roles:   rolesFromClaims(claims),
	}, nil
}

func subjectFromClaims(claims jwt.MapClaims) string {
	subject, _ := claims["sub"].(string)
	return subject
}

func rolesFromClaims(claims jwt.MapClaims) []string {
	roles := make([]string, 0)
	appendStringSlice := func(values any) {
		items, ok := values.([]any)
		if !ok {
			return
		}
		for _, item := range items {
			role, ok := item.(string)
			if ok && role != "" {
				roles = append(roles, role)
			}
		}
	}

	appendStringSlice(claims["roles"])

	if realmAccess, ok := claims["realm_access"].(map[string]any); ok {
		appendStringSlice(realmAccess["roles"])
	}

	if resourceAccess, ok := claims["resource_access"].(map[string]any); ok {
		for _, clientAccess := range resourceAccess {
			clientRoles, ok := clientAccess.(map[string]any)
			if !ok {
				continue
			}
			appendStringSlice(clientRoles["roles"])
		}
	}

	return roles
}

func NewTestToken(secret string, roles ...string) (string, error) {
	if secret == "" {
		return "", errors.New("secret is required")
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub":   "test-user",
		"roles": roles,
	})

	return token.SignedString([]byte(secret))
}
