// Device Desk
// Copyright (c) 2026 Daniel S. Cahill <Christ.fitness23@gmail.com>
// Licensed under the MIT License. See LICENSE in the project root.

package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"
)

const pbkdfIter = 600000 // OWASP 2023+ recommendation for PBKDF2-HMAC-SHA256

var roleRank = map[string]int{"viewer": 1, "operator": 2, "admin": 3}

func hashPassword(pw string) (hash, salt string, iter int) {
	s := make([]byte, 16)
	rand.Read(s)
	k, _ := pbkdf2.Key(sha256.New, pw, s, pbkdfIter, 32)
	return base64.StdEncoding.EncodeToString(k), base64.StdEncoding.EncodeToString(s), pbkdfIter
}

func checkPassword(u *User, pw string) bool {
	s, err1 := base64.StdEncoding.DecodeString(u.Salt)
	want, err2 := base64.StdEncoding.DecodeString(u.Hash)
	if err1 != nil || err2 != nil || u.Iter < 1 {
		return false
	}
	k, err := pbkdf2.Key(sha256.New, pw, s, u.Iter, len(want))
	return err == nil && subtle.ConstantTimeCompare(k, want) == 1
}

// dummy work so a login for an unknown user takes as long as a real one
var dummyUser = func() User { h, s, i := hashPassword("not-a-real-password-x"); return User{Hash: h, Salt: s, Iter: i} }()

func passwordProblem(pw, username string) error {
	if len([]rune(pw)) < 12 {
		return errors.New("Password must be at least 12 characters.")
	}
	if len(pw) > 256 {
		return errors.New("Password is too long.")
	}
	if strings.Contains(strings.ToLower(pw), strings.ToLower(username)) && username != "" {
		return errors.New("Password can't contain the username.")
	}
	kinds := 0
	var up, lo, di, ot bool
	for _, r := range pw {
		switch {
		case unicode.IsUpper(r):
			up = true
		case unicode.IsLower(r):
			lo = true
		case unicode.IsDigit(r):
			di = true
		default:
			ot = true
		}
	}
	for _, b := range []bool{up, lo, di, ot} {
		if b {
			kinds++
		}
	}
	if kinds < 3 {
		return errors.New("Use at least three of: uppercase, lowercase, numbers, symbols.")
	}
	return nil
}

func validUsername(u string) bool {
	if len(u) < 3 || len(u) > 32 {
		return false
	}
	for _, r := range u {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// ---------- sessions (kept in memory; a restart signs everyone out) ----------

type Session struct {
	User    string
	Created time.Time
	Seen    time.Time
	CSRF    string
}

type Sessions struct {
	mu sync.Mutex
	m  map[string]*Session // key: sha256(token) so a memory dump doesn't reveal live tokens
}

func tokenKey(t string) string { h := sha256.Sum256([]byte(t)); return hex.EncodeToString(h[:]) }

func randToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Sessions) New(user string) (token string, sess *Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	token = randToken()
	sess = &Session{User: user, Created: time.Now(), Seen: time.Now(), CSRF: randToken()}
	s.m[tokenKey(token)] = sess
	return
}

func (s *Sessions) Get(token string, idle time.Duration) *Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := tokenKey(token)
	sess := s.m[k]
	if sess == nil {
		return nil
	}
	if time.Since(sess.Seen) > idle || time.Since(sess.Created) > 12*time.Hour {
		delete(s.m, k)
		return nil
	}
	sess.Seen = time.Now()
	return sess
}

func (s *Sessions) Delete(token string) {
	s.mu.Lock()
	delete(s.m, tokenKey(token))
	s.mu.Unlock()
}

// DropUser signs a user out everywhere (password change, disable, delete, role change).
func (s *Sessions) DropUser(user string, except string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ek := ""
	if except != "" {
		ek = tokenKey(except)
	}
	for k, v := range s.m {
		if strings.EqualFold(v.User, user) && k != ek {
			delete(s.m, k)
		}
	}
}

// ---------- login throttling ----------
// Per IP and per username: after 5 failures, lock for 1, 2, 4 ... up to 30 minutes.

type Throttle struct {
	mu sync.Mutex
	m  map[string]*fails
}
type fails struct {
	n     int
	until time.Time
	last  time.Time
}

func (t *Throttle) Blocked(keys ...string) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	var worst time.Duration
	for _, k := range keys {
		if f := t.m[k]; f != nil {
			if d := time.Until(f.until); d > worst {
				worst = d
			}
		}
	}
	return worst
}

func (t *Throttle) Fail(keys ...string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, k := range keys {
		f := t.m[k]
		if f == nil || time.Since(f.last) > time.Hour {
			f = &fails{}
			t.m[k] = f
		}
		f.n++
		f.last = time.Now()
		if f.n >= 5 {
			d := time.Minute << min(f.n-5, 5)
			if d > 30*time.Minute {
				d = 30 * time.Minute
			}
			f.until = time.Now().Add(d)
		}
	}
}

func (t *Throttle) Clear(keys ...string) {
	t.mu.Lock()
	for _, k := range keys {
		delete(t.m, k)
	}
	t.mu.Unlock()
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h // never trust X-Forwarded-For: there is no proxy in front of this app
}

func isLoopback(r *http.Request) bool {
	ip := net.ParseIP(clientIP(r))
	return ip != nil && ip.IsLoopback()
}
