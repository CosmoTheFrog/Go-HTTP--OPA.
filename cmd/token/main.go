package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"intelsy-opa-auth/internal/auth"
)

func main() {
	rolesValue := flag.String("role", "reader", "comma-separated roles")
	secret := flag.String("secret", "dev-secret", "HS256 JWT secret")
	flag.Parse()

	roles := splitRoles(*rolesValue)
	token, err := auth.NewTestToken(*secret, roles...)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	fmt.Println(token)
}

func splitRoles(value string) []string {
	items := strings.Split(value, ",")
	roles := make([]string, 0, len(items))
	for _, item := range items {
		role := strings.TrimSpace(item)
		if role != "" {
			roles = append(roles, role)
		}
	}
	return roles
}
