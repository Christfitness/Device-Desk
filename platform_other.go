//go:build !windows

// Device Desk
// Copyright (c) 2026 Daniel S. Cahill <Christ.fitness23@gmail.com>
// Licensed under the MIT License. See LICENSE in the project root.

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

func defaultDataDir() string { h, _ := os.UserConfigDir(); return filepath.Join(h, appName) }

func pingHost(ip string) (bool, int) {
	err := exec.Command("ping", "-c", "1", "-W", "1", ip).Run()
	return err == nil, -1
}

func openWindow(url string) { fmt.Println("open", url) }
func openFolder(dir string) { fmt.Println("folder", dir) }
func fail(msg string)       { fmt.Fprintln(os.Stderr, msg); os.Exit(1) }

// Non-Windows builds are for development only: the token is stored as-is,
// protected only by the data file's 0600 permissions.
const protectScheme = "plain:"

func protect(b []byte) ([]byte, error)   { return b, nil }
func unprotect(b []byte) ([]byte, error) { return b, nil }
