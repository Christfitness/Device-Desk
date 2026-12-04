// Device Desk
// Copyright (c) 2026 Daniel S. Cahill <Christ.fitness23@gmail.com>
// Licensed under the MIT License. See LICENSE in the project root.

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// The audit log is append-only JSON lines. Each entry stores the SHA-256 of
// the previous entry plus its own contents, so editing or deleting any past
// line breaks the chain and "Verify" reports exactly where.

type AuditEntry struct {
	T      int64  `json:"t"`
	User   string `json:"user"`
	IP     string `json:"ip"`
	Action string `json:"action"`
	Detail string `json:"detail"`
	Prev   string `json:"prev"`
	Hash   string `json:"hash"`
}

type Audit struct {
	mu   sync.Mutex
	file string
	last string
}

func entryHash(e AuditEntry) string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func openAudit(dir string) *Audit {
	a := &Audit{file: filepath.Join(dir, "audit.log"), last: "genesis"}
	if f, err := os.Open(a.file); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			var e AuditEntry
			if json.Unmarshal(sc.Bytes(), &e) == nil && e.Hash != "" {
				a.last = e.Hash
			}
		}
		f.Close()
	}
	return a
}

func (a *Audit) Log(user, ip, action, detail string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	e := AuditEntry{T: time.Now().UnixMilli(), User: user, IP: ip, Action: action, Detail: detail, Prev: a.last}
	e.Hash = entryHash(e)
	b, _ := json.Marshal(e)
	f, err := os.OpenFile(a.file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	f.Write(append(b, '\n'))
	f.Sync()
	f.Close()
	a.last = e.Hash
}

// Read returns the newest entries first, up to limit.
func (a *Audit) Read(limit int) []AuditEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	var all []AuditEntry
	if f, err := os.Open(a.file); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			var e AuditEntry
			if json.Unmarshal(sc.Bytes(), &e) == nil {
				all = append(all, e)
			}
		}
		f.Close()
	}
	out := []AuditEntry{}
	for i := len(all) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, all[i])
	}
	return out
}

// Verify walks the chain. ok=false gives the 1-based line where it breaks.
func (a *Audit) Verify() (ok bool, count int, badLine int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := os.Open(a.file)
	if err != nil {
		return true, 0, 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	prev := "genesis"
	for sc.Scan() {
		count++
		var e AuditEntry
		if json.Unmarshal(sc.Bytes(), &e) != nil || e.Prev != prev || entryHash(e) != e.Hash {
			return false, count, count
		}
		prev = e.Hash
	}
	return true, count, 0
}
