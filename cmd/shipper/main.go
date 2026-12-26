package main

import (
	"os"

	"github.com/twosdai/crawler/internal/observability"
)

func main() {
	observability.NewLogger(os.Stdout).Info("shipper scaffold: no artifact transfer configured")
}
