// Device Desk
// Copyright (c) 2026 Daniel S. Cahill <Christ.fitness23@gmail.com>
// Licensed under the MIT License. See LICENSE in the project root.

package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---------- data model ----------

type DeviceType struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Device struct {
	ID     string `json:"id"`
	Tag    string `json:"tag"`
	Type   string `json:"type"`
	Serial string `json:"serial"`
	IP     string `json:"ip"`
	Notes  string `json:"notes"`
	Active bool   `json:"active"`
}

type Person struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Group  string `json:"group"`
	Active bool   `json:"active"`
}

type Loan struct {
	ID       string `json:"id"`
	DeviceID string `json:"deviceId"`
	Tag      string `json:"tag"`
	Type     string `json:"type"`
	PersonID string `json:"personId"`
	Name     string `json:"name"`
	Out      int64  `json:"out"`
	In       int64  `json:"in"`
	Open     bool   `json:"open"`
	OutBy    string `json:"outBy"`
	InBy     string `json:"inBy"`
}

type User struct {
	Username   string `json:"username"`
	Role       string `json:"role"` // admin | operator | viewer
	Hash       string `json:"hash"`
	Salt       string `json:"salt"`
	Iter       int    `json:"iter"`
	Disabled   bool   `json:"disabled"`
	MustChange bool   `json:"mustChange"`
	Created    int64  `json:"created"`
	PwChanged  int64  `json:"pwChanged"`
}

type MDM struct {
	Mode     string `json:"mode"` // off | simulated | webhook
	URL      string `json:"url"`
	TokenEnc string `json:"tokenEnc"`
}

type Settings struct {
	OrgName        string `json:"orgName"`
	OverdueHours   int    `json:"overdueHours"`
	AllowUnknown   bool   `json:"allowUnknown"`
	OnePerType     bool   `json:"onePerType"`
	MonitorOn      bool   `json:"monitorOn"`
	MonitorSeconds int    `json:"monitorSeconds"`
	SessionMinutes int    `json:"sessionMinutes"`
	NetworkAccess  bool   `json:"networkAccess"`
	MDM            MDM    `json:"mdm"`
}

type Data struct {
	Version  int          `json:"version"`
	Settings Settings     `json:"settings"`
	Types    []DeviceType `json:"types"`
	Devices  []Device     `json:"devices"`
	People   []Person     `json:"people"`
	Loans    []Loan       `json:"loans"`
	Users    []User       `json:"users"`
}

// ---------- store ----------

type Store struct {
	mu   sync.RWMutex
	d    Data
	file string
	dir  string
	rev  int64 // bumps on every change; clients poll it
}

func defaultData() Data {
	return Data{
		Version: 1,
		Settings: Settings{OrgName: "Device Desk", OverdueHours: 12, AllowUnknown: true, OnePerType: true,
			MonitorOn: true, MonitorSeconds: 60, SessionMinutes: 60, MDM: MDM{Mode: "off"}},
		Types:   []DeviceType{{"scanner", "Handheld scanner"}, {"ring", "Ring scanner"}, {"printer", "Mobile printer"}},
		Devices: []Device{}, People: []Person{}, Loans: []Loan{}, Users: []User{},
	}
}

func openStore(dir string) (*Store, error) {
	s := &Store{dir: dir, file: filepath.Join(dir, "devicedesk.json"), rev: time.Now().UnixMilli()}
	b, err := os.ReadFile(s.file)
	if errors.Is(err, os.ErrNotExist) {
		s.d = defaultData()
		return s, s.saveLocked()
	}
	if err != nil {
		return nil, err
	}
	d := defaultData()
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("the data file %s is damaged (%v). Restore a copy from the backups folder", s.file, err)
	}
	s.d = d
	s.backup()
	return s, nil
}

// saveLocked writes atomically: temp file, then rename over the old one.
func (s *Store) saveLocked() error {
	b, err := json.MarshalIndent(s.d, "", " ")
	if err != nil {
		return err
	}
	tmp := s.file + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.file); err != nil {
		return err
	}
	s.rev++
	return nil
}

// Update runs fn under the write lock and saves; on error or save failure
// the in-memory data is rolled back so memory and disk never disagree.
func (s *Store) Update(fn func(d *Data) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap, _ := json.Marshal(s.d)
	if err := fn(&s.d); err != nil {
		json.Unmarshal(snap, &s.d)
		return err
	}
	if err := s.saveLocked(); err != nil {
		var back Data
		json.Unmarshal(snap, &back)
		s.d = back
		return fmt.Errorf("could not save: %w", err)
	}
	return nil
}

func (s *Store) View(fn func(d *Data)) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	fn(&s.d)
}

func (s *Store) Rev() int64 { s.mu.RLock(); defer s.mu.RUnlock(); return s.rev }

func (s *Store) backup() {
	b, err := os.ReadFile(s.file)
	if err != nil {
		return
	}
	dir := filepath.Join(s.dir, "backups")
	os.MkdirAll(dir, 0700)
	name := filepath.Join(dir, "devicedesk-"+time.Now().Format("2006-01-02")+".json")
	if _, err := os.Stat(name); err != nil {
		os.WriteFile(name, b, 0600)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "devicedesk-*.json"))
	sort.Strings(files)
	for len(files) > 60 {
		os.Remove(files[0])
		files = files[1:]
	}
}

// ---------- helpers ----------

func newID() string {
	b := make([]byte, 9)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// key normalises a tag, serial or person ID for matching: case and spaces don't matter.
func key(s string) string {
	return strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "_", "").Replace(strings.TrimSpace(s)))
}

func (d *Data) device(id string) *Device {
	for i := range d.Devices {
		if d.Devices[i].ID == id {
			return &d.Devices[i]
		}
	}
	return nil
}

func (d *Data) person(id string) *Person {
	k := key(id)
	for i := range d.People {
		if key(d.People[i].ID) == k {
			return &d.People[i]
		}
	}
	return nil
}

func (d *Data) user(name string) *User {
	for i := range d.Users {
		if strings.EqualFold(d.Users[i].Username, name) {
			return &d.Users[i]
		}
	}
	return nil
}

func (d *Data) typeName(id string) string {
	for _, t := range d.Types {
		if t.ID == id {
			return t.Name
		}
	}
	return id
}

func (d *Data) openLoans(deviceID string) []int {
	var out []int
	for i, l := range d.Loans {
		if l.Open && l.DeviceID == deviceID {
			out = append(out, i)
		}
	}
	return out
}
