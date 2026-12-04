// Device Desk
// Copyright (c) 2026 Daniel S. Cahill <Christ.fitness23@gmail.com>
// Licensed under the MIT License. See LICENSE in the project root.

package main

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

func lim(s string, n int) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, s))
	if r := []rune(s); len(r) > n {
		s = string(r[:n])
	}
	return s
}

func meJSON(u *User, s *Session) map[string]any {
	return map[string]any{"username": u.Username, "role": u.Role, "mustChange": u.MustChange, "csrf": s.CSRF}
}

// ---------- sign-in ----------

func (a *App) status(w http.ResponseWriter, r *http.Request) {
	var setup bool
	var org string
	a.st.View(func(d *Data) { setup, org = len(d.Users) == 0, d.Settings.OrgName })
	writeJSON(w, 200, map[string]any{"needsSetup": setup, "org": org, "local": isLoopback(r)})
}

func (a *App) setup(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || !sameOrigin(r) || r.Header.Get("X-Requested-With") != "devicedesk" {
		writeJSON(w, 403, map[string]any{"error": "Request blocked for security. Reload the page."})
		return
	}
	if !isLoopback(r) {
		writeJSON(w, 403, map[string]any{"error": "The first admin account can only be created on the PC running Device Desk."})
		return
	}
	var in struct{ Username, Password, OrgName string }
	if err := decode(r, &in, 4096); err != nil {
		writeErr(w, err)
		return
	}
	var done bool
	a.st.View(func(d *Data) { done = len(d.Users) > 0 })
	if done {
		writeJSON(w, 409, map[string]any{"error": "Setup is already done. Please sign in."})
		return
	}
	in.Username = strings.TrimSpace(in.Username)
	if !validUsername(in.Username) {
		writeErr(w, bad("Username: 3–32 letters, numbers, dot, dash or underscore."))
		return
	}
	if err := passwordProblem(in.Password, in.Username); err != nil {
		writeErr(w, bad(err.Error()))
		return
	}
	h, s, it := hashPassword(in.Password)
	err := a.st.Update(func(d *Data) error {
		if len(d.Users) > 0 {
			return apiErr{code: 409, msg: "Setup is already done. Please sign in."}
		}
		d.Users = append(d.Users, User{Username: in.Username, Role: "admin", Hash: h, Salt: s, Iter: it, Created: time.Now().UnixMilli(), PwChanged: time.Now().UnixMilli()})
		if o := lim(in.OrgName, 60); o != "" {
			d.Settings.OrgName = o
		}
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	a.audit.Log(in.Username, clientIP(r), "setup", "Created first admin account")
	tok, sess := a.sess.New(in.Username)
	a.setCookie(w, r, tok, 0)
	writeJSON(w, 200, map[string]any{"me": map[string]any{"username": in.Username, "role": "admin", "mustChange": false, "csrf": sess.CSRF}})
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || !sameOrigin(r) || r.Header.Get("X-Requested-With") != "devicedesk" {
		writeJSON(w, 403, map[string]any{"error": "Request blocked for security. Reload the page."})
		return
	}
	var in struct{ Username, Password string }
	if err := decode(r, &in, 4096); err != nil {
		writeErr(w, err)
		return
	}
	ip := clientIP(r)
	uk := "u:" + strings.ToLower(strings.TrimSpace(in.Username))
	if d := a.thr.Blocked("ip:"+ip, uk); d > 0 {
		writeJSON(w, 429, map[string]any{"error": fmt.Sprintf("Too many failed sign-ins. Try again in %d minute(s).", int(d.Minutes())+1)})
		return
	}
	var u User
	var found bool
	a.st.View(func(d *Data) {
		if p := d.user(strings.TrimSpace(in.Username)); p != nil {
			u, found = *p, true
		}
	})
	ok := false
	if found {
		ok = checkPassword(&u, in.Password)
	} else {
		checkPassword(&dummyUser, in.Password) // same timing for unknown names
	}
	if !ok || u.Disabled {
		a.thr.Fail("ip:"+ip, uk)
		a.audit.Log(lim(in.Username, 40), ip, "login-failed", "")
		writeJSON(w, 401, map[string]any{"error": "Wrong username or password."})
		return
	}
	a.thr.Clear(uk)
	tok, sess := a.sess.New(u.Username)
	a.setCookie(w, r, tok, 0)
	a.audit.Log(u.Username, ip, "login", "")
	writeJSON(w, 200, map[string]any{"me": meJSON(&u, sess)})
}

func (a *App) me(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	writeJSON(w, 200, map[string]any{"me": meJSON(u.User, u.Sess)})
	return nil
}

func (a *App) logout(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	a.sess.Delete(u.Token)
	a.setCookie(w, r, "", -1)
	a.audit.Log(u.User.Username, u.IP, "logout", "")
	w.WriteHeader(204)
	return nil
}

func (a *App) password(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	var in struct{ Current, New string }
	if err := decode(r, &in, 4096); err != nil {
		return err
	}
	if !checkPassword(u.User, in.Current) {
		a.audit.Log(u.User.Username, u.IP, "password-change-failed", "wrong current password")
		return bad("Your current password is wrong.")
	}
	if in.Current == in.New {
		return bad("Choose a different password from the current one.")
	}
	if err := passwordProblem(in.New, u.User.Username); err != nil {
		return bad(err.Error())
	}
	h, s, it := hashPassword(in.New)
	if err := a.st.Update(func(d *Data) error {
		p := d.user(u.User.Username)
		p.Hash, p.Salt, p.Iter, p.MustChange, p.PwChanged = h, s, it, false, time.Now().UnixMilli()
		return nil
	}); err != nil {
		return err
	}
	a.sess.DropUser(u.User.Username, u.Token) // sign out everywhere else
	a.audit.Log(u.User.Username, u.IP, "password-changed", "")
	u.User.MustChange = false
	writeJSON(w, 200, map[string]any{"me": meJSON(u.User, u.Sess)})
	return nil
}

// ---------- reading ----------

func (a *App) state(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	rev := a.st.Rev()
	if r.URL.Query().Get("rev") == strconv.FormatInt(rev, 10) {
		writeJSON(w, 200, map[string]any{"same": true})
		return nil
	}
	var out map[string]any
	a.st.View(func(d *Data) {
		var open []Loan
		for _, l := range d.Loans {
			if l.Open {
				open = append(open, l)
			}
		}
		s := d.Settings
		out = map[string]any{"rev": rev, "types": d.Types, "devices": d.Devices, "people": d.People, "open": open,
			"settings": map[string]any{"orgName": s.OrgName, "overdueHours": s.OverdueHours, "allowUnknown": s.AllowUnknown,
				"onePerType": s.OnePerType, "monitorOn": s.MonitorOn, "monitorSeconds": s.MonitorSeconds, "sessionMinutes": s.SessionMinutes,
				"networkAccess": s.NetworkAccess, "mdmMode": s.MDM.Mode}}
	})
	writeJSON(w, 200, out)
	return nil
}

func (a *App) netstatus(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	writeJSON(w, 200, a.mon.Snapshot())
	return nil
}

func (a *App) loansMatching(q string, limit int) ([]Loan, int) {
	q = strings.ToLower(strings.TrimSpace(q))
	var out []Loan
	total := 0
	a.st.View(func(d *Data) {
		for i := len(d.Loans) - 1; i >= 0; i-- { // newest first
			l := d.Loans[i]
			if q != "" && !strings.Contains(strings.ToLower(l.Tag+" "+l.PersonID+" "+l.Name+" "+d.typeName(l.Type)), q) {
				continue
			}
			total++
			if limit <= 0 || len(out) < limit {
				out = append(out, l)
			}
		}
	})
	sort.SliceStable(out, func(i, j int) bool { return out[i].Out > out[j].Out })
	return out, total
}

func (a *App) history(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	rows, total := a.loansMatching(r.URL.Query().Get("q"), 300)
	if rows == nil {
		rows = []Loan{}
	}
	writeJSON(w, 200, map[string]any{"rows": rows, "total": total})
	return nil
}

// csvSafe stops spreadsheet formula injection (a cell starting = + - @ runs as a formula in Excel).
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (a *App) exportCSV(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	rows, _ := a.loansMatching("", 0)
	names := map[string]string{}
	a.st.View(func(d *Data) {
		for _, t := range d.Types {
			names[t.ID] = t.Name
		}
	})
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="device-desk-history-`+time.Now().Format("2006-01-02")+`.csv"`)
	w.Write([]byte("\uFEFF"))
	cw := csv.NewWriter(w)
	cw.Write([]string{"Device", "Type", "Person ID", "Name", "Checked out", "Checked in", "Minutes out", "Out by", "In by"})
	f := func(ms int64) string {
		if ms == 0 {
			return ""
		}
		return time.UnixMilli(ms).Format("2006-01-02 15:04")
	}
	for _, l := range rows {
		end := l.In
		if l.Open {
			end = time.Now().UnixMilli()
		}
		cw.Write([]string{csvSafe(l.Tag), csvSafe(names[l.Type]), csvSafe(l.PersonID), csvSafe(l.Name), f(l.Out), f(l.In),
			strconv.FormatInt((end-l.Out)/60000, 10), csvSafe(l.OutBy), csvSafe(l.InBy)})
	}
	cw.Flush()
	a.audit.Log(u.User.Username, u.IP, "export", "History CSV")
	return nil
}

// ---------- check out / in ----------

func (a *App) checkout(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	var in struct {
		DeviceID, Person, Name string
		Confirm                bool
	}
	if err := decode(r, &in, 4096); err != nil {
		return err
	}
	pid := lim(in.Person, 40)
	if pid == "" {
		return bad("Scan or type the person's ID.")
	}
	var loan Loan
	err := a.st.Update(func(d *Data) error {
		dv := d.device(in.DeviceID)
		if dv == nil {
			return bad("That device isn't in the inventory.")
		}
		if !dv.Active {
			return bad(dv.Tag + " is retired and can't be checked out.")
		}
		if len(d.openLoans(dv.ID)) > 0 {
			return conflict(dv.Tag+" is already checked out.", map[string]any{"refresh": true})
		}
		var reasons []string
		name := lim(in.Name, 80)
		p := d.person(pid)
		if p == nil || !p.Active {
			if !d.Settings.AllowUnknown {
				return bad(pid + " isn't on the people list. An admin can add them.")
			}
			if p == nil {
				reasons = append(reasons, pid+" isn't on the people list.")
			} else {
				reasons = append(reasons, pid+" is marked inactive.")
				name = p.Name
			}
		} else {
			pid, name = p.ID, p.Name
		}
		if d.Settings.OnePerType {
			for _, l := range d.Loans {
				if l.Open && key(l.PersonID) == key(pid) && l.Type == dv.Type {
					reasons = append(reasons, fmt.Sprintf("They already have %s (%s).", l.Tag, d.typeName(dv.Type)))
				}
			}
		}
		if len(reasons) > 0 && !in.Confirm {
			return conflict("Please confirm.", map[string]any{"needConfirm": true, "reasons": reasons, "known": p != nil})
		}
		loan = Loan{ID: newID(), DeviceID: dv.ID, Tag: dv.Tag, Type: dv.Type, PersonID: pid, Name: name,
			Out: time.Now().UnixMilli(), Open: true, OutBy: u.User.Username}
		d.Loans = append(d.Loans, loan)
		return nil
	})
	if err != nil {
		return err
	}
	a.audit.Log(u.User.Username, u.IP, "check-out", loan.Tag+" to "+loan.PersonID)
	writeJSON(w, 200, loan)
	return nil
}

func (a *App) checkin(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	var in struct{ DeviceID string }
	if err := decode(r, &in, 1024); err != nil {
		return err
	}
	var closed []Loan
	err := a.st.Update(func(d *Data) error {
		idx := d.openLoans(in.DeviceID)
		if len(idx) == 0 {
			return conflict("That device isn't checked out.", map[string]any{"refresh": true})
		}
		t := time.Now().UnixMilli()
		for _, i := range idx {
			d.Loans[i].Open, d.Loans[i].In, d.Loans[i].InBy = false, t, u.User.Username
			closed = append(closed, d.Loans[i])
		}
		return nil
	})
	if err != nil {
		return err
	}
	a.audit.Log(u.User.Username, u.IP, "check-in", closed[0].Tag+" from "+closed[0].PersonID)
	writeJSON(w, 200, closed[0])
	return nil
}

// ---------- network tools ----------

func (a *App) deviceIP(id string) (Device, string, error) {
	var dv Device
	var ok bool
	a.st.View(func(d *Data) {
		if p := d.device(id); p != nil {
			dv, ok = *p, true
		}
	})
	if !ok {
		return dv, "", bad("That device isn't in the inventory.")
	}
	ip, valid := validDeviceIP(dv.IP)
	if !valid {
		return dv, "", bad(dv.Tag + " has no IP address. An admin can add one in Inventory.")
	}
	return dv, ip, nil
}

func (a *App) netPing(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	var in struct{ DeviceID string }
	if err := decode(r, &in, 1024); err != nil {
		return err
	}
	dv, ip, err := a.deviceIP(in.DeviceID)
	if err != nil {
		return err
	}
	s := a.mon.PingOne(dv.ID, ip)
	a.audit.Log(u.User.Username, u.IP, "ping", fmt.Sprintf("%s (%s): online=%v", dv.Tag, ip, s.Online))
	writeJSON(w, 200, s)
	return nil
}

func (a *App) netPorts(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	var in struct {
		DeviceID string
		Ports    []int
	}
	if err := decode(r, &in, 2048); err != nil {
		return err
	}
	dv, ip, err := a.deviceIP(in.DeviceID)
	if err != nil {
		return err
	}
	ports, err := cleanPorts(in.Ports)
	if err != nil {
		return bad(err.Error())
	}
	res := CheckPorts(ip, ports)
	a.audit.Log(u.User.Username, u.IP, "port-check", fmt.Sprintf("%s (%s) ports %v", dv.Tag, ip, ports))
	writeJSON(w, 200, res)
	return nil
}

func (a *App) remote(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	var in struct{ DeviceID, Action, Password, ConfirmTag string }
	if err := decode(r, &in, 4096); err != nil {
		return err
	}
	label, ok := remoteActions[in.Action]
	if !ok {
		return bad("Unknown action.")
	}
	var dv Device
	var found bool
	var m MDM
	var typeName string
	a.st.View(func(d *Data) {
		if p := d.device(in.DeviceID); p != nil {
			dv, found, typeName = *p, true, d.typeName(p.Type)
		}
		m = d.Settings.MDM
	})
	if !found {
		return bad("That device isn't in the inventory.")
	}
	if dangerous[in.Action] {
		if d := a.thr.Blocked("re:" + u.User.Username); d > 0 {
			return apiErr{code: 429, msg: "Too many wrong passwords. Try again later."}
		}
		if !checkPassword(u.User, in.Password) {
			a.thr.Fail("re:" + u.User.Username)
			a.audit.Log(u.User.Username, u.IP, "remote-denied", label+" on "+dv.Tag+": wrong password")
			return bad("Your password is wrong.")
		}
		a.thr.Clear("re:" + u.User.Username)
	}
	if in.Action == "wipe" && key(in.ConfirmTag) != key(dv.Tag) {
		return bad("Type the device tag exactly to confirm the wipe.")
	}
	msg, err := sendRemote(m, dv, typeName, in.Action, u.User.Username)
	if err != nil {
		a.audit.Log(u.User.Username, u.IP, "remote-failed", label+" on "+dv.Tag+": "+err.Error())
		return bad(err.Error())
	}
	a.audit.Log(u.User.Username, u.IP, "remote-"+in.Action, label+" on "+dv.Tag+" — "+msg)
	writeJSON(w, 200, map[string]any{"message": msg, "simulated": m.Mode == "simulated"})
	return nil
}
