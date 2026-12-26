package main

import (
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/twosdai/crawler/internal/api"
	"github.com/twosdai/crawler/internal/observability"
)

func main() {
	logger := observability.NewLogger(os.Stdout)
	server := &http.Server{
		Addr:              "127.0.0.1:8080",
		Handler:           api.NewHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	logger.Info("starting API", "addr", server.Addr)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("API stopped", "error", err)
		os.Exit(1)
	}
}
