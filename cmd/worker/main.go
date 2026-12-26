package main

import (
	"os"

	"github.com/twosdai/crawler/internal/observability"
)

func main() {
	observability.NewLogger(os.Stdout).Info("worker scaffold: no pipeline stages configured")
}
