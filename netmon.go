// Device Desk
// Copyright (c) 2026 Daniel S. Cahill <Christ.fitness23@gmail.com>
// Licensed under the MIT License. See LICENSE in the project root.

package main

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type NetStatus struct {
	Online   bool   `json:"online"`
	Checked  int64  `json:"checked"`
	LastSeen int64  `json:"lastSeen"`
	RTT      int    `json:"rtt"` // ms, -1 unknown
	Note     string `json:"note,omitempty"`
}

type Monitor struct {
	mu sync.RWMutex
	m  map[string]NetStatus // by device ID
	st *Store
}

// validDeviceIP accepts a single unicast IPv4/IPv6 address, nothing else
// (no hostnames, ranges or broadcast), so it is always safe to hand to ping.
func validDeviceIP(s string) (string, bool) {
	ip := net.ParseIP(s)
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
		return "", false
	}
	return ip.String(), true
}

func (mo *Monitor) Snapshot() map[string]NetStatus {
	mo.mu.RLock()
	defer mo.mu.RUnlock()
	out := make(map[string]NetStatus, len(mo.m))
	for k, v := range mo.m {
		out[k] = v
	}
	return out
}

func (mo *Monitor) record(id string, ok bool, rtt int) NetStatus {
	mo.mu.Lock()
	defer mo.mu.Unlock()
	s := mo.m[id]
	s.Online, s.Checked, s.RTT = ok, time.Now().UnixMilli(), rtt
	if ok {
		s.LastSeen = s.Checked
	}
	mo.m[id] = s
	return s
}

func (mo *Monitor) PingOne(id, ip string) NetStatus {
	ok, rtt := probeHost(ip)
	return mo.record(id, ok, rtt)
}

// probeHost tries ping first. Many networks block ping, so if there's no reply
// it tries a TCP connection to a few common ports: an answer, or even an active
// "connection refused", proves the device is on the network.
func probeHost(ip string) (bool, int) {
	if ok, rtt := pingHost(ip); ok {
		return true, rtt
	}
	type res struct {
		up  bool
		rtt int
	}
	ports := []int{443, 80, 9100, 22, 5555, 8080}
	ch := make(chan res, len(ports))
	for _, p := range ports {
		go func(p int) {
			t := time.Now()
			c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(p)), 1200*time.Millisecond)
			ms := int(time.Since(t).Milliseconds())
			if err == nil {
				c.Close()
				ch <- res{true, ms}
				return
			}
			ch <- res{errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(strings.ToLower(err.Error()), "refused"), ms}
		}(p)
	}
	for range ports {
		if r := <-ch; r.up {
			return true, r.rtt
		}
	}
	return false, -1
}

func (mo *Monitor) sweep() {
	type job struct{ id, ip string }
	var jobs []job
	keep := map[string]bool{}
	mo.st.View(func(d *Data) {
		for _, dv := range d.Devices {
			if ip, ok := validDeviceIP(dv.IP); ok && dv.Active {
				jobs = append(jobs, job{dv.ID, ip})
				keep[dv.ID] = true
			}
		}
	})
	mo.mu.Lock() // forget devices that were deleted or lost their IP
	for k := range mo.m {
		if !keep[k] {
			delete(mo.m, k)
		}
	}
	mo.mu.Unlock()
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func(j job) {
			defer wg.Done()
			mo.PingOne(j.id, j.ip)
			<-sem
		}(j)
	}
	wg.Wait()
}

// Run checks every device on the set interval, and within a few seconds
// whenever the inventory changes (so a new IP shows its status right away).
func (mo *Monitor) Run() {
	var last time.Time
	lastSig := "-"
	for {
		var on bool
		var secs int
		var sig strings.Builder
		mo.st.View(func(d *Data) {
			on, secs = d.Settings.MonitorOn, d.Settings.MonitorSeconds
			for _, dv := range d.Devices {
				fmt.Fprintf(&sig, "%s=%s:%v;", dv.ID, dv.IP, dv.Active)
			}
		})
		if secs < 15 {
			secs = 15
		}
		if on && (time.Since(last) >= time.Duration(secs)*time.Second || sig.String() != lastSig) {
			lastSig = sig.String()
			mo.sweep()
			last = time.Now()
		}
		time.Sleep(3 * time.Second)
	}
}

type PortResult struct {
	Port int    `json:"port"`
	Open bool   `json:"open"`
	Note string `json:"note"`
}

var wellKnown = map[int]string{22: "SSH", 23: "Telnet", 80: "HTTP", 443: "HTTPS", 515: "LPD printing", 631: "IPP printing", 5555: "Android debug (ADB)", 9100: "Raw printing", 8080: "HTTP alt", 3389: "Remote Desktop", 5900: "VNC"}

// CheckPorts tries a TCP connection to each port. It is only ever called with
// the IP of a registered device, so the app can't be used to scan other hosts.
func CheckPorts(ip string, ports []int) []PortResult {
	res := make([]PortResult, len(ports))
	var wg sync.WaitGroup
	for i, p := range ports {
		wg.Add(1)
		go func(i, p int) {
			defer wg.Done()
			c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(p)), 1500*time.Millisecond)
			if err == nil {
				c.Close()
			}
			res[i] = PortResult{Port: p, Open: err == nil, Note: wellKnown[p]}
		}(i, p)
	}
	wg.Wait()
	sort.Slice(res, func(a, b int) bool { return res[a].Port < res[b].Port })
	return res
}

func cleanPorts(in []int) ([]int, error) {
	if len(in) == 0 {
		return []int{22, 80, 443, 5555, 9100}, nil
	}
	if len(in) > 20 {
		return nil, fmt.Errorf("Check at most 20 ports at a time.")
	}
	seen := map[int]bool{}
	var out []int
	for _, p := range in {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("Port %d is out of range.", p)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}
