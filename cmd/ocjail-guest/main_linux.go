//go:build linux

package main

import (
	"os"

	"ocjail/internal/guest"
)

func main() {
	os.Exit(guest.Main(os.Args))
}
