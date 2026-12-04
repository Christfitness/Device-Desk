// Device Desk
// Copyright (c) 2026 Daniel S. Cahill <Christ.fitness23@gmail.com>
// Licensed under the MIT License. See LICENSE in the project root.

package main

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// ---------- inventory ----------

func cleanDevice(d *Data, in Device) (Device, error) {
	in.Tag, in.Serial, in.Notes, in.Type = lim(in.Tag, 32), lim(in.Serial, 64), lim(in.Notes, 200), lim(in.Type, 40)
	in.IP = strings.TrimSpace(in.IP)
	if in.Tag == "" {
		return in, bad("Every device needs an asset tag.")
	}
	ok := false
	for _, t := range d.Types {
		if t.ID == in.Type || strings.EqualFold(t.Name, in.Type) {
			in.Type, ok = t.ID, true
		}
	}
	if !ok {
		return in, bad("Unknown device type “" + in.Type + "”. Add it under Device types first.")
	}
	if in.IP != "" {
		ip, valid := validDeviceIP(in.IP)
		if !valid {
			return in, bad("“" + in.IP + "” isn't a valid IP address.")
		}
		in.IP = ip
	}
	for _, o := range d.Devices {
		if o.ID == in.ID {
			continue
		}
		if key(o.Tag) == key(in.Tag) || key(o.Serial) == key(in.Tag) {
			return in, bad("Tag " + in.Tag + " is already used by " + o.Tag + ".")
		}
		if in.Serial != "" && (key(o.Serial) == key(in.Serial) || key(o.Tag) == key(in.Serial)) {
			return in, bad("Serial " + in.Serial + " is already used by " + o.Tag + ".")
		}
		if in.IP != "" && o.IP == in.IP {
			return in, bad("IP " + in.IP + " is already used by " + o.Tag + ".")
		}
	}
	return in, nil
}

func (a *App) deviceSave(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	var in Device
	if err := decode(r, &in, 4096); err != nil {
		return err
	}
	var saved Device
	err := a.st.Update(func(d *Data) error {
		c, err := cleanDevice(d, in)
		if err != nil {
			return err
		}
		if c.ID == "" {
			c.ID = newID()
			d.Devices = append(d.Devices, c)
		} else if p := d.device(c.ID); p != nil {
			*p = c
			for i := range d.Loans { // keep open loans showing the current tag
				if d.Loans[i].Open && d.Loans[i].DeviceID == c.ID {
					d.Loans[i].Tag, d.Loans[i].Type = c.Tag, c.Type
				}
			}
		} else {
			return bad("That device no longer exists.")
		}
		saved = c
		return nil
	})
	if err != nil {
		return err
	}
	a.audit.Log(u.User.Username, u.IP, "device-save", fmt.Sprintf("%s type=%s serial=%s ip=%s active=%v", saved.Tag, saved.Type, saved.Serial, saved.IP, saved.Active))
	writeJSON(w, 200, saved)
	return nil
}

func (a *App) deviceDelete(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	var in struct{ ID string }
	if err := decode(r, &in, 1024); err != nil {
		return err
	}
	var tag string
	err := a.st.Update(func(d *Data) error {
		if len(d.openLoans(in.ID)) > 0 {
			return bad("Check the device in before deleting it.")
		}
		for i, dv := range d.Devices {
			if dv.ID == in.ID {
				tag = dv.Tag
				d.Devices = append(d.Devices[:i], d.Devices[i+1:]...)
				return nil
			}
		}
		return bad("That device no longer exists.")
	})
	if err != nil {
		return err
	}
	a.audit.Log(u.User.Username, u.IP, "device-delete", tag)
	w.WriteHeader(204)
	return nil
}

func readCSV(text string, need []string) ([]map[string]string, error) {
	cr := csv.NewReader(strings.NewReader(strings.TrimPrefix(text, "\uFEFF")))
	cr.FieldsPerRecord = -1
	cr.TrimLeadingSpace = true
	recs, err := cr.ReadAll()
	if err != nil {
		return nil, bad("The CSV couldn't be read: " + err.Error())
	}
	if len(recs) < 2 {
		return nil, bad("The CSV needs a header row and at least one data row.")
	}
	if len(recs) > 5001 {
		return nil, bad("Import at most 5,000 rows at a time.")
	}
	idx := map[string]int{}
	for i, h := range recs[0] {
		idx[strings.ToLower(strings.TrimSpace(h))] = i
	}
	for _, n := range need {
		if _, ok := idx[n]; !ok {
			return nil, bad("The header row must include: " + strings.Join(need, ", "))
		}
	}
	var out []map[string]string
	for _, rec := range recs[1:] {
		m := map[string]string{}
		empty := true
		for k, i := range idx {
			if i < len(rec) {
				m[k] = rec[i]
				if strings.TrimSpace(rec[i]) != "" {
					empty = false
				}
			}
		}
		if !empty {
			out = append(out, m)
		}
	}
	return out, nil
}

func (a *App) deviceImport(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	var in struct{ CSV string }
	if err := decode(r, &in, 2<<20); err != nil {
		return err
	}
	rows, err := readCSV(in.CSV, []string{"tag", "type"})
	if err != nil {
		return err
	}
	added, updated := 0, 0
	var problems []string
	err = a.st.Update(func(d *Data) error {
		for i, row := range rows {
			dv := Device{Tag: row["tag"], Type: row["type"], Serial: row["serial"], IP: row["ip"], Notes: row["notes"], Active: true}
			for _, o := range d.Devices {
				if key(o.Tag) == key(dv.Tag) {
					dv.ID, dv.Active = o.ID, o.Active
				}
			}
			c, err := cleanDevice(d, dv)
			if err != nil {
				problems = append(problems, fmt.Sprintf("Row %d: %s", i+2, err.Error()))
				continue
			}
			if c.ID == "" {
				c.ID = newID()
				d.Devices = append(d.Devices, c)
				added++
			} else {
				*d.device(c.ID) = c
				updated++
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	a.audit.Log(u.User.Username, u.IP, "device-import", fmt.Sprintf("%d added, %d updated, %d problems", added, updated, len(problems)))
	writeJSON(w, 200, map[string]any{"added": added, "updated": updated, "problems": problems})
	return nil
}

// ---------- people ----------

func cleanPerson(d *Data, in Person, origID string) (Person, error) {
	in.ID, in.Name, in.Group = lim(in.ID, 40), lim(in.Name, 80), lim(in.Group, 40)
	if in.ID == "" {
		return in, bad("Every person needs an ID (the code they scan).")
	}
	for _, o := range d.People {
		if key(o.ID) == key(in.ID) && key(o.ID) != key(origID) {
			return in, bad("ID " + in.ID + " is already on the list.")
		}
	}
	return in, nil
}

func (a *App) personSave(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	var in struct {
		Orig   string
		Person Person
	}
	if err := decode(r, &in, 4096); err != nil {
		return err
	}
	var saved Person
	err := a.st.Update(func(d *Data) error {
		c, err := cleanPerson(d, in.Person, in.Orig)
		if err != nil {
			return err
		}
		if in.Orig == "" {
			d.People = append(d.People, c)
		} else if p := d.person(in.Orig); p != nil {
			*p = c
		} else {
			return bad("That person is no longer on the list.")
		}
		saved = c
		return nil
	})
	if err != nil {
		return err
	}
	a.audit.Log(u.User.Username, u.IP, "person-save", saved.ID)
	writeJSON(w, 200, saved)
	return nil
}

func (a *App) personDelete(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	var in struct{ ID string }
	if err := decode(r, &in, 1024); err != nil {
		return err
	}
	err := a.st.Update(func(d *Data) error {
		for i, p := range d.People {
			if key(p.ID) == key(in.ID) {
				d.People = append(d.People[:i], d.People[i+1:]...)
				return nil
			}
		}
		return bad("That person is no longer on the list.")
	})
	if err != nil {
		return err
	}
	a.audit.Log(u.User.Username, u.IP, "person-delete", in.ID)
	w.WriteHeader(204)
	return nil
}

func (a *App) peopleImport(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	var in struct {
		CSV     string
		Replace bool
	}
	if err := decode(r, &in, 2<<20); err != nil {
		return err
	}
	rows, err := readCSV(in.CSV, []string{"id"})
	if err != nil {
		return err
	}
	added, updated, retired := 0, 0, 0
	var problems []string
	err = a.st.Update(func(d *Data) error {
		seen := map[string]bool{}
		for i, row := range rows {
			p := Person{ID: row["id"], Name: row["name"], Group: row["group"], Active: true}
			orig := ""
			if o := d.person(p.ID); o != nil {
				orig = o.ID
			}
			c, err := cleanPerson(d, p, orig)
			if err != nil {
				problems = append(problems, fmt.Sprintf("Row %d: %s", i+2, err.Error()))
				continue
			}
			seen[key(c.ID)] = true
			if orig == "" {
				d.People = append(d.People, c)
				added++
			} else {
				*d.person(orig) = c
				updated++
			}
		}
		if in.Replace { // people missing from the new list become inactive (history is kept)
			for i := range d.People {
				if !seen[key(d.People[i].ID)] && d.People[i].Active {
					d.People[i].Active = false
					retired++
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	a.audit.Log(u.User.Username, u.IP, "people-import", fmt.Sprintf("%d added, %d updated, %d made inactive", added, updated, retired))
	writeJSON(w, 200, map[string]any{"added": added, "updated": updated, "retired": retired, "problems": problems})
	return nil
}

func (a *App) typesSave(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	var in struct{ Types []DeviceType }
	if err := decode(r, &in, 8192); err != nil {
		return err
	}
	if len(in.Types) == 0 || len(in.Types) > 30 {
		return bad("Keep between 1 and 30 device types.")
	}
	err := a.st.Update(func(d *Data) error {
		seen := map[string]bool{}
		var out []DeviceType
		for _, t := range in.Types {
			t.Name = lim(t.Name, 40)
			if t.Name == "" {
				return bad("Every device type needs a name.")
			}
			if t.ID == "" {
				t.ID = newID()[:8]
			}
			if seen[strings.ToLower(t.Name)] {
				return bad("Two types are called “" + t.Name + "”.")
			}
			seen[strings.ToLower(t.Name)] = true
			out = append(out, t)
		}
		for _, dv := range d.Devices {
			still := false
			for _, t := range out {
				still = still || t.ID == dv.Type
			}
			if !still {
				return bad("Type “" + d.typeName(dv.Type) + "” is still used by " + dv.Tag + ". Change those devices first.")
			}
		}
		d.Types = out
		return nil
	})
	if err != nil {
		return err
	}
	a.audit.Log(u.User.Username, u.IP, "types-save", fmt.Sprintf("%d types", len(in.Types)))
	w.WriteHeader(204)
	return nil
}

// ---------- user accounts ----------

func (a *App) usersList(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	var out []map[string]any
	a.st.View(func(d *Data) {
		for _, x := range d.Users {
			out = append(out, map[string]any{"username": x.Username, "role": x.Role, "disabled": x.Disabled, "mustChange": x.MustChange, "created": x.Created, "pwChanged": x.PwChanged})
		}
	})
	writeJSON(w, 200, out)
	return nil
}

func admins(d *Data, except string) int {
	n := 0
	for _, x := range d.Users {
		if x.Role == "admin" && !x.Disabled && !strings.EqualFold(x.Username, except) {
			n++
		}
	}
	return n
}

func (a *App) userSave(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	var in struct {
		Username, Role, Password string
		New, Disabled            bool
	}
	if err := decode(r, &in, 4096); err != nil {
		return err
	}
	in.Username = strings.TrimSpace(in.Username)
	if _, ok := roleRank[in.Role]; !ok {
		return bad("Pick a role.")
	}
	if in.Password != "" {
		if err := passwordProblem(in.Password, in.Username); err != nil {
			return bad(err.Error())
		}
	}
	var h, s string
	var it int
	if in.Password != "" {
		h, s, it = hashPassword(in.Password)
	}
	err := a.st.Update(func(d *Data) error {
		p := d.user(in.Username)
		if in.New {
			if !validUsername(in.Username) {
				return bad("Username: 3–32 letters, numbers, dot, dash or underscore.")
			}
			if p != nil {
				return bad("That username is taken.")
			}
			if in.Password == "" {
				return bad("Set a temporary password.")
			}
			d.Users = append(d.Users, User{Username: in.Username, Role: in.Role, Hash: h, Salt: s, Iter: it, MustChange: true, Disabled: in.Disabled, Created: time.Now().UnixMilli(), PwChanged: time.Now().UnixMilli()})
			return nil
		}
		if p == nil {
			return bad("That account no longer exists.")
		}
		if (in.Role != "admin" || in.Disabled) && p.Role == "admin" && admins(d, p.Username) == 0 {
			return bad("There must always be at least one active admin.")
		}
		if strings.EqualFold(p.Username, u.User.Username) && (in.Disabled || in.Role != p.Role) {
			return bad("You can't change your own role or disable yourself.")
		}
		p.Role, p.Disabled = in.Role, in.Disabled
		if in.Password != "" { // admin reset: user must pick a new one at next sign-in
			p.Hash, p.Salt, p.Iter, p.MustChange, p.PwChanged = h, s, it, true, time.Now().UnixMilli()
		}
		return nil
	})
	if err != nil {
		return err
	}
	if !in.New {
		a.sess.DropUser(in.Username, "") // new role / reset takes effect immediately
	}
	what := "user-update"
	if in.New {
		what = "user-create"
	}
	a.audit.Log(u.User.Username, u.IP, what, fmt.Sprintf("%s role=%s disabled=%v passwordReset=%v", in.Username, in.Role, in.Disabled, in.Password != ""))
	w.WriteHeader(204)
	return nil
}

func (a *App) userDelete(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	var in struct{ Username string }
	if err := decode(r, &in, 1024); err != nil {
		return err
	}
	if strings.EqualFold(in.Username, u.User.Username) {
		return bad("You can't delete your own account.")
	}
	err := a.st.Update(func(d *Data) error {
		for i, x := range d.Users {
			if strings.EqualFold(x.Username, in.Username) {
				if x.Role == "admin" && admins(d, x.Username) == 0 {
					return bad("There must always be at least one active admin.")
				}
				d.Users = append(d.Users[:i], d.Users[i+1:]...)
				return nil
			}
		}
		return bad("That account no longer exists.")
	})
	if err != nil {
		return err
	}
	a.sess.DropUser(in.Username, "")
	a.audit.Log(u.User.Username, u.IP, "user-delete", in.Username)
	w.WriteHeader(204)
	return nil
}

// ---------- settings ----------

func (a *App) settingsSave(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	var in struct {
		OrgName                                            string
		OverdueHours, MonitorSeconds, SessionMinutes       int
		AllowUnknown, OnePerType, MonitorOn, NetworkAccess bool
	}
	if err := decode(r, &in, 4096); err != nil {
		return err
	}
	if in.OverdueHours < 1 || in.OverdueHours > 720 || in.MonitorSeconds < 15 || in.MonitorSeconds > 3600 || in.SessionMinutes < 5 || in.SessionMinutes > 720 {
		return bad("A number is out of range: overdue 1–720 hours, network check 15–3600 seconds, sign-out 5–720 minutes.")
	}
	var was bool
	err := a.st.Update(func(d *Data) error {
		was = d.Settings.NetworkAccess
		if in.NetworkAccess && !was && !isLoopback(r) {
			return bad("Network access can only be turned on at the PC running Device Desk.")
		}
		s := &d.Settings
		s.OrgName = lim(in.OrgName, 60)
		if s.OrgName == "" {
			s.OrgName = "Device Desk"
		}
		s.OverdueHours, s.MonitorSeconds, s.SessionMinutes = in.OverdueHours, in.MonitorSeconds, in.SessionMinutes
		s.AllowUnknown, s.OnePerType, s.MonitorOn, s.NetworkAccess = in.AllowUnknown, in.OnePerType, in.MonitorOn, in.NetworkAccess
		return nil
	})
	if err != nil {
		return err
	}
	a.audit.Log(u.User.Username, u.IP, "settings", fmt.Sprintf("overdue=%dh monitor=%v/%ds signout=%dm unknown=%v onePerType=%v network=%v", in.OverdueHours, in.MonitorOn, in.MonitorSeconds, in.SessionMinutes, in.AllowUnknown, in.OnePerType, in.NetworkAccess))
	if was != in.NetworkAccess && a.onChange != nil {
		a.onChange()
	}
	w.WriteHeader(204)
	return nil
}

func (a *App) mdmSave(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	var in struct {
		Mode, URL, Token string
		KeepToken        bool
	}
	if err := decode(r, &in, 8192); err != nil {
		return err
	}
	var m MDM
	switch in.Mode {
	case "off", "simulated":
		m.Mode = in.Mode
	case "webhook":
		uu, err := validWebhook(in.URL)
		if err != nil {
			return bad(err.Error())
		}
		m.Mode, m.URL = "webhook", uu
	default:
		return bad("Pick a mode.")
	}
	err := a.st.Update(func(d *Data) error {
		if m.Mode == "webhook" {
			if in.KeepToken && in.Token == "" {
				m.TokenEnc = d.Settings.MDM.TokenEnc
			} else {
				enc, err := encToken(lim(in.Token, 4096))
				if err != nil {
					return fmt.Errorf("couldn't encrypt the token: %v", err)
				}
				m.TokenEnc = enc
			}
		}
		d.Settings.MDM = m
		return nil
	})
	if err != nil {
		return err
	}
	a.audit.Log(u.User.Username, u.IP, "mdm-settings", "mode="+m.Mode+" url="+m.URL)
	w.WriteHeader(204)
	return nil
}

func (a *App) adminInfo(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	var m MDM
	var net bool
	a.st.View(func(d *Data) { m, net = d.Settings.MDM, d.Settings.NetworkAccess })
	var addrs []string
	if net {
		for _, ip := range localIPs() {
			if ip.To4() != nil {
				addrs = append(addrs, fmt.Sprintf("https://%s:%d", ip, a.netPort))
			}
		}
	}
	writeJSON(w, 200, map[string]any{"mdmMode": m.Mode, "mdmURL": m.URL, "mdmHasToken": m.TokenEnc != "",
		"addresses": addrs, "fingerprint": a.certFP, "dataDir": a.st.dir, "local": isLoopback(r), "netPort": a.netPort})
	return nil
}

func (a *App) auditList(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	writeJSON(w, 200, a.audit.Read(500))
	return nil
}

func (a *App) auditVerify(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	ok, n, line := a.audit.Verify()
	writeJSON(w, 200, map[string]any{"ok": ok, "count": n, "badLine": line})
	return nil
}

func (a *App) openFolder(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	if !isLoopback(r) {
		return bad("This only works on the PC running Device Desk.")
	}
	openFolder(a.st.dir)
	w.WriteHeader(204)
	return nil
}

func (a *App) shutdown(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	if !isLoopback(r) {
		return bad("The server can only be stopped from the PC running it.")
	}
	a.audit.Log(u.User.Username, u.IP, "shutdown", "")
	w.WriteHeader(204)
	go func() { time.Sleep(300 * time.Millisecond); a.stop() }()
	return nil
}

// ---------- demo data (made-up, for showing the app) ----------

func (a *App) sample(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	err := a.st.Update(func(d *Data) error {
		if len(d.Devices) > 0 || len(d.People) > 0 {
			return bad("Demo data can only be added to an empty inventory and people list.")
		}
		has := map[string]bool{}
		for _, t := range d.Types {
			has[t.ID] = true
		}
		for _, t := range defaultData().Types {
			if !has[t.ID] {
				d.Types = append(d.Types, t)
			}
		}
		add := func(prefix, typ string, n, ipBase int) {
			for i := 1; i <= n; i++ {
				d.Devices = append(d.Devices, Device{ID: newID(), Tag: fmt.Sprintf("%s-%03d", prefix, i), Type: typ,
					Serial: fmt.Sprintf("DEMO%s%05d", prefix, 10000+i*37), IP: fmt.Sprintf("192.0.2.%d", ipBase+i), Active: true})
			}
		}
		add("SCN", "scanner", 24, 10) // 192.0.2.0/24 is reserved for documentation: never a real device
		add("RNG", "ring", 12, 60)
		add("PRN", "printer", 8, 100)
		groups := []string{"Receiving", "Shipping", "Inventory", "Returns"}
		for i := 1; i <= 40; i++ {
			d.People = append(d.People, Person{ID: fmt.Sprintf("demo%03d", i), Name: fmt.Sprintf("Demo User %02d", i), Group: groups[i%4], Active: true})
		}
		return nil
	})
	if err != nil {
		return err
	}
	a.audit.Log(u.User.Username, u.IP, "demo-data", "44 demo devices, 40 demo people")
	w.WriteHeader(204)
	return nil
}
