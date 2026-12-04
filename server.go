// Device Desk
// Copyright (c) 2026 Daniel S. Cahill <Christ.fitness23@gmail.com>
// Licensed under the MIT License. See LICENSE in the project root.

package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

type App struct {
	st       *Store
	audit    *Audit
	sess     *Sessions
	thr      *Throttle
	mon      *Monitor
	port     int
	netPort  int
	certFP   string
	onChange func() // called when network access is switched on/off
	stop     func()
}

type ctxUser struct {
	User  *User
	Sess  *Session
	Token string
	IP    string
}

type apiErr struct {
	code int
	msg  string
	data map[string]any
}

func (e apiErr) Error() string { return e.msg }
func bad(msg string) error     { return apiErr{code: 400, msg: msg} }
func conflict(msg string, data map[string]any) error {
	return apiErr{code: 409, msg: msg, data: data}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	var ae apiErr
	if errors.As(err, &ae) {
		body := map[string]any{"error": ae.msg}
		for k, v := range ae.data {
			body[k] = v
		}
		writeJSON(w, ae.code, body)
		return
	}
	writeJSON(w, 500, map[string]any{"error": err.Error()})
}

func decode(r *http.Request, v any, max int64) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, max))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return bad("The request wasn't understood.")
	}
	return nil
}

// ---------- security wrapper for every response ----------

func (a *App) secure(next http.Handler, tlsMode bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		h.Set("Cache-Control", "no-store")
		if tlsMode {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		} else {
			// local window only: block DNS-rebinding by insisting on our own host name
			p := strconv.Itoa(a.port)
			if r.Host != "127.0.0.1:"+p && r.Host != "localhost:"+p {
				http.Error(w, "Forbidden", 403)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func cookieName(r *http.Request) string {
	if r.TLS != nil {
		return "__Host-dd_session" // browser enforces Secure, Path=/ and no Domain
	}
	return "dd_session"
}

func (a *App) setCookie(w http.ResponseWriter, r *http.Request, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: cookieName(r), Value: token, Path: "/", HttpOnly: true,
		Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode, MaxAge: maxAge})
}

// sameOrigin rejects cross-site requests: the Origin header (when sent) must be us.
func sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return r.Header.Get("Sec-Fetch-Site") == "" || r.Header.Get("Sec-Fetch-Site") == "same-origin" || r.Header.Get("Sec-Fetch-Site") == "none"
	}
	u, err := url.Parse(o)
	return err == nil && u.Host == r.Host
}

func (a *App) idle() time.Duration {
	m := 60
	a.st.View(func(d *Data) { m = d.Settings.SessionMinutes })
	if m < 5 {
		m = 5
	}
	return time.Duration(m) * time.Minute
}

// handler kinds
type authed func(w http.ResponseWriter, r *http.Request, u ctxUser) error

// need wraps an API endpoint with: method check, sign-in, role, CSRF token.
func (a *App) need(role, method string, fn authed) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method {
			writeJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		c, err := r.Cookie(cookieName(r))
		if err != nil {
			writeJSON(w, 401, map[string]any{"error": "Please sign in."})
			return
		}
		sess := a.sess.Get(c.Value, a.idle())
		if sess == nil {
			writeJSON(w, 401, map[string]any{"error": "Your session ended. Please sign in again."})
			return
		}
		var u User
		var found bool
		a.st.View(func(d *Data) {
			if p := d.user(sess.User); p != nil {
				u, found = *p, true
			}
		})
		if !found || u.Disabled {
			a.sess.Delete(c.Value)
			writeJSON(w, 401, map[string]any{"error": "Please sign in."})
			return
		}
		if method != "GET" {
			if !sameOrigin(r) || r.Header.Get("X-CSRF") == "" || r.Header.Get("X-CSRF") != sess.CSRF {
				writeJSON(w, 403, map[string]any{"error": "Request blocked for security. Reload the page."})
				return
			}
		}
		if u.MustChange && r.URL.Path != "/api/password" && r.URL.Path != "/api/me" && r.URL.Path != "/api/logout" {
			writeJSON(w, 403, map[string]any{"error": "Change your password first.", "mustChange": true})
			return
		}
		if roleRank[u.Role] < roleRank[role] {
			writeJSON(w, 403, map[string]any{"error": "Your account doesn't have permission for that."})
			return
		}
		if err := fn(w, r, ctxUser{User: &u, Sess: sess, Token: c.Value, IP: clientIP(r)}); err != nil {
			writeErr(w, err)
		}
	}
}

func (a *App) routes(static http.Handler) *http.ServeMux {
	m := http.NewServeMux()
	m.Handle("/", static)
	m.HandleFunc("/api/hello", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "devicedesk") })
	m.HandleFunc("/api/status", a.status)
	m.HandleFunc("/api/setup", a.setup)
	m.HandleFunc("/api/login", a.login)
	// window keep-alive: same-origin only (the custom header can't be sent cross-site without CORS, which we never allow)
	m.HandleFunc("/api/keepalive", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.Header.Get("X-Requested-With") == "devicedesk" && sameOrigin(r) {
			keepAlive(r)
		}
		w.WriteHeader(204)
	})
	m.HandleFunc("/api/bye", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.Header.Get("X-Requested-With") == "devicedesk" && sameOrigin(r) {
			bye(r)
		}
		w.WriteHeader(204)
	})

	m.HandleFunc("/api/me", a.need("viewer", "GET", a.me))
	m.HandleFunc("/api/logout", a.need("viewer", "POST", a.logout))
	m.HandleFunc("/api/password", a.need("viewer", "POST", a.password))
	m.HandleFunc("/api/state", a.need("viewer", "GET", a.state))
	m.HandleFunc("/api/netstatus", a.need("viewer", "GET", a.netstatus))
	m.HandleFunc("/api/history", a.need("viewer", "GET", a.history))
	m.HandleFunc("/api/export.csv", a.need("operator", "GET", a.exportCSV))

	m.HandleFunc("/api/checkout", a.need("operator", "POST", a.checkout))
	m.HandleFunc("/api/checkin", a.need("operator", "POST", a.checkin))
	m.HandleFunc("/api/net/ping", a.need("operator", "POST", a.netPing))
	m.HandleFunc("/api/net/ports", a.need("operator", "POST", a.netPorts))
	m.HandleFunc("/api/remote", a.need("admin", "POST", a.remote))

	m.HandleFunc("/api/devices/save", a.need("admin", "POST", a.deviceSave))
	m.HandleFunc("/api/devices/delete", a.need("admin", "POST", a.deviceDelete))
	m.HandleFunc("/api/devices/import", a.need("admin", "POST", a.deviceImport))
	m.HandleFunc("/api/people/save", a.need("admin", "POST", a.personSave))
	m.HandleFunc("/api/people/delete", a.need("admin", "POST", a.personDelete))
	m.HandleFunc("/api/people/import", a.need("admin", "POST", a.peopleImport))
	m.HandleFunc("/api/types/save", a.need("admin", "POST", a.typesSave))
	m.HandleFunc("/api/users", a.need("admin", "GET", a.usersList))
	m.HandleFunc("/api/users/save", a.need("admin", "POST", a.userSave))
	m.HandleFunc("/api/users/delete", a.need("admin", "POST", a.userDelete))
	m.HandleFunc("/api/settings", a.need("admin", "POST", a.settingsSave))
	m.HandleFunc("/api/mdm", a.need("admin", "POST", a.mdmSave))
	m.HandleFunc("/api/admininfo", a.need("admin", "GET", a.adminInfo))
	m.HandleFunc("/api/audit", a.need("admin", "GET", a.auditList))
	m.HandleFunc("/api/audit/verify", a.need("admin", "GET", a.auditVerify))
	m.HandleFunc("/api/sample", a.need("admin", "POST", a.sample))
	m.HandleFunc("/api/openfolder", a.need("admin", "POST", a.openFolder))
	m.HandleFunc("/api/shutdown", a.need("admin", "POST", a.shutdown))
	return m
}
