//go:build windows

// Device Desk
// Copyright (c) 2026 Daniel S. Cahill <Christ.fitness23@gmail.com>
// Licensed under the MIT License. See LICENSE in the project root.

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

func defaultDataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, appName)
}

func hidden(c *exec.Cmd) *exec.Cmd {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	return c
}

var rttRe = regexp.MustCompile(`[=<]\s*(\d+)\s*ms`)

// pingHost runs Windows' own ping.exe (no admin rights needed). The IP has
// already been validated and is passed as a separate argument, never via a shell.
func pingHost(ip string) (bool, int) {
	start := time.Now()
	out, _ := hidden(exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "PING.EXE"), "-n", "1", "-w", "1000", ip)).Output()
	s := string(out)
	if !strings.Contains(strings.ToUpper(s), "TTL=") {
		return false, -1
	}
	if m := rttRe.FindStringSubmatch(s); m != nil {
		n, _ := strconv.Atoi(m[1])
		return true, n
	}
	return true, int(time.Since(start).Milliseconds())
}

func openWindow(url string) {
	profile := filepath.Join(os.Getenv("LOCALAPPDATA"), appName, "window")
	args := []string{"--app=" + url, "--user-data-dir=" + profile, "--no-first-run", "--no-default-browser-check", "--window-size=1280,900"}
	for _, p := range []string{
		filepath.Join(os.Getenv("ProgramFiles(x86)"), `Microsoft\Edge\Application\msedge.exe`),
		filepath.Join(os.Getenv("ProgramFiles"), `Microsoft\Edge\Application\msedge.exe`),
		filepath.Join(os.Getenv("LOCALAPPDATA"), `Microsoft\Edge\Application\msedge.exe`),
		filepath.Join(os.Getenv("ProgramFiles"), `Google\Chrome\Application\chrome.exe`),
		filepath.Join(os.Getenv("ProgramFiles(x86)"), `Google\Chrome\Application\chrome.exe`),
		filepath.Join(os.Getenv("LOCALAPPDATA"), `Google\Chrome\Application\chrome.exe`),
	} {
		if _, err := os.Stat(p); err == nil && exec.Command(p, args...).Start() == nil {
			return
		}
	}
	hidden(exec.Command("rundll32", "url.dll,FileProtocolHandler", url)).Start()
}

func openFolder(dir string) { exec.Command("explorer", dir).Start() }

func fail(msg string) {
	t, _ := syscall.UTF16PtrFromString(appName)
	m, _ := syscall.UTF16PtrFromString(msg)
	syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), 0x10)
	os.Exit(1)
}

// ---------- DPAPI: the MDM token is encrypted with Windows' own key store ----------

const protectScheme = "dpapi:"

type blob struct {
	n uint32
	p *byte
}

var (
	crypt32   = syscall.NewLazyDLL("crypt32.dll")
	kernel32  = syscall.NewLazyDLL("kernel32.dll")
	cProtect  = crypt32.NewProc("CryptProtectData")
	cUnprot   = crypt32.NewProc("CryptUnprotectData")
	localFree = kernel32.NewProc("LocalFree")
)

const cryptLocalMachine = 0x4 // any account on THIS PC can decrypt; useless if copied to another PC
const cryptUIForbidden = 0x1

func dpapi(proc *syscall.LazyProc, in []byte) ([]byte, error) {
	if len(in) == 0 {
		return nil, nil
	}
	src := blob{uint32(len(in)), &in[0]}
	var dst blob
	var r uintptr
	var err error
	if proc == cProtect {
		r, _, err = proc.Call(uintptr(unsafe.Pointer(&src)), 0, 0, 0, 0, cryptLocalMachine|cryptUIForbidden, uintptr(unsafe.Pointer(&dst)))
	} else {
		r, _, err = proc.Call(uintptr(unsafe.Pointer(&src)), 0, 0, 0, 0, cryptUIForbidden, uintptr(unsafe.Pointer(&dst)))
	}
	if r == 0 {
		return nil, err
	}
	defer localFree.Call(uintptr(unsafe.Pointer(dst.p)))
	out := make([]byte, dst.n)
	copy(out, unsafe.Slice(dst.p, dst.n))
	return out, nil
}

func protect(b []byte) ([]byte, error)   { return dpapi(cProtect, b) }
func unprotect(b []byte) ([]byte, error) { return dpapi(cUnprot, b) }
