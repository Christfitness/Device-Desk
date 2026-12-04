// Device Desk
// Copyright (c) 2026 Daniel S. Cahill <Christ.fitness23@gmail.com>
// Licensed under the MIT License. See LICENSE in the project root.

// Device Desk: check devices in and out, track their IP and online status,
// and send remote actions through an MDM. Runs as a single Windows program.
package main

import (
	"context"
	"crypto/tls"
	"embed"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"time"
)

const appName = "Device Desk"

//go:embed web
var webFS embed.FS

// static serves the embedded page with fixed content types (Windows can map
// .js to text/plain in the registry, which nosniff would then block).
func static() http.Handler {
	sub, _ := fs.Sub(webFS, "web")
	types := map[string]string{".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml"}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" && r.Method != "HEAD" {
			http.Error(w, "method not allowed", 405)
			return
		}
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p == "" {
			p = "index.html"
		}
		b, err := fs.ReadFile(sub, p)
		ct, ok := types[path.Ext(p)]
		if err != nil || !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", ct)
		w.Write(b)
	})
}

// ---------- keep-alive: quit when the local window closes (unless serving the network) ----------

var (
	kaMu    sync.Mutex
	lastKA  = time.Now()
	gotKA   bool
	byeTime time.Time
)

func keepAlive(r *http.Request) {
	if !isLoopback(r) {
		return
	}
	kaMu.Lock()
	lastKA, gotKA, byeTime = time.Now(), true, time.Time{}
	kaMu.Unlock()
}

func bye(r *http.Request) {
	if !isLoopback(r) {
		return
	}
	kaMu.Lock()
	byeTime = time.Now()
	kaMu.Unlock()
}

func alreadyRunning(port int) bool {
	c := http.Client{Timeout: 2 * time.Second}
	r, err := c.Get(fmt.Sprintf("http://127.0.0.1:%d/api/hello", port))
	if err != nil {
		return false
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, 64))
	return string(b) == "devicedesk"
}

func main() {
	port := flag.Int("port", 47900, "local port for this PC's window")
	netPort := flag.Int("netport", 47943, "HTTPS port for other PCs (when network access is on)")
	dir := flag.String("data", "", "data folder (default: ProgramData\\Device Desk)")
	noWin := flag.Bool("nowindow", false, "run without opening a window (keeps running until stopped)")
	flag.Parse()

	local := fmt.Sprintf("http://127.0.0.1:%d/", *port)
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		if alreadyRunning(*port) {
			openWindow(local)
			return
		}
		fail(fmt.Sprintf("Port %d is in use by another program, so %s can't start.", *port, appName))
	}

	dataDir := *dir
	if dataDir == "" {
		dataDir = defaultDataDir()
	}
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		fail("Can't create the data folder " + dataDir + ": " + err.Error())
	}
	st, err := openStore(dataDir)
	if err != nil {
		fail(err.Error())
	}

	app := &App{st: st, audit: openAudit(dataDir), sess: &Sessions{m: map[string]*Session{}},
		thr: &Throttle{m: map[string]*fails{}}, port: *port, netPort: *netPort}
	app.mon = &Monitor{m: map[string]NetStatus{}, st: st}
	go app.mon.Run()

	mux := app.routes(static())
	srv := &http.Server{Handler: app.secure(mux, false), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 32 << 10}
	go srv.Serve(ln)

	// network (HTTPS) listener, started and stopped from Settings
	var netMu sync.Mutex
	var netSrv *http.Server
	applyNet := func() {
		netMu.Lock()
		defer netMu.Unlock()
		var want bool
		st.View(func(d *Data) { want = d.Settings.NetworkAccess })
		if !want && netSrv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			netSrv.Shutdown(ctx)
			cancel()
			netSrv = nil
			app.audit.Log("system", "", "network-off", "")
		}
		if want && netSrv == nil {
			cfg, fp, err := loadOrCreateCert(dataDir)
			if err != nil {
				app.audit.Log("system", "", "network-error", "certificate: "+err.Error())
				return
			}
			app.certFP = fp
			l, err := net.Listen("tcp", fmt.Sprintf(":%d", *netPort))
			if err != nil {
				app.audit.Log("system", "", "network-error", err.Error())
				return
			}
			netSrv = &http.Server{Handler: app.secure(mux, true), TLSConfig: cfg, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 32 << 10}
			go netSrv.Serve(tls.NewListener(l, cfg))
			app.audit.Log("system", "", "network-on", fmt.Sprintf("HTTPS on port %d", *netPort))
		}
	}
	app.onChange = applyNet
	app.stop = func() { st.mu.Lock(); os.Exit(0) } // lock: let any save in progress finish
	applyNet()
	app.audit.Log("system", "", "start", "data folder "+dataDir)

	if *noWin {
		fmt.Println("Device Desk running:", local)
		select {}
	}
	openWindow(local)
	for {
		time.Sleep(2 * time.Second)
		var netOn bool
		st.View(func(d *Data) { netOn = d.Settings.NetworkAccess })
		if netOn {
			continue // other PCs may be using it; stop it from Settings
		}
		kaMu.Lock()
		idle, got, b := time.Since(lastKA), gotKA, !byeTime.IsZero() && time.Since(byeTime) > 8*time.Second
		kaMu.Unlock()
		if (got && b) || (got && idle > 4*time.Minute) || (!got && idle > 3*time.Minute) {
			app.audit.Log("system", "", "stop", "window closed")
			app.stop()
		}
	}
}
