//go:build !linux

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "ocjail-guest is a Linux-only helper for the ocjail microVM")
	os.Exit(2)
}
