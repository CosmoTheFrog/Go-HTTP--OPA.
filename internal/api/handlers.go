package api

import (
	"encoding/json"
	"net/http"

	"go.uber.org/zap"
)

func ResourceHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]string{
			"resource": "protected data",
		}); err != nil {
			zap.L().Error("write resource response", zap.Error(err))
		}
	})
}
