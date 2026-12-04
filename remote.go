// Device Desk
// Copyright (c) 2026 Daniel S. Cahill <Christ.fitness23@gmail.com>
// Licensed under the MIT License. See LICENSE in the project root.

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Remote actions are sent to a device-management (MDM) system, which is what
// actually locks, wipes or reboots a device. Device Desk never connects to a
// device to control it directly.

var remoteActions = map[string]string{
	"locate": "Locate / play sound",
	"lock":   "Lock screen",
	"reboot": "Restart",
	"wipe":   "Factory reset (wipe)",
}

// actions that need the admin's password typed again
var dangerous = map[string]bool{"lock": true, "wipe": true, "reboot": true}

func validWebhook(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return "", errors.New("Enter a full URL, like https://mdm.example.com/api/devicedesk")
	}
	if u.Scheme == "https" {
		return u.String(), nil
	}
	if u.Scheme == "http" {
		if ip := net.ParseIP(u.Hostname()); (ip != nil && ip.IsLoopback()) || u.Hostname() == "localhost" {
			return u.String(), nil
		}
	}
	return "", errors.New("The connector URL must use https:// (plain http is only allowed for this same PC).")
}

func encToken(tok string) (string, error) {
	if tok == "" {
		return "", nil
	}
	b, err := protect([]byte(tok))
	if err != nil {
		return "", err
	}
	return protectScheme + base64.StdEncoding.EncodeToString(b), nil
}

func decToken(enc string) (string, error) {
	if enc == "" {
		return "", nil
	}
	i := strings.IndexByte(enc, ':')
	if i < 0 {
		return "", errors.New("stored token is unreadable")
	}
	b, err := base64.StdEncoding.DecodeString(enc[i+1:])
	if err != nil {
		return "", err
	}
	if enc[:i+1] != protectScheme {
		return "", errors.New("the stored token was saved on a different system; enter it again")
	}
	p, err := unprotect(b)
	return string(p), err
}

var hookClient = &http.Client{
	Timeout:       15 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func sendRemote(m MDM, dv Device, typeName, action, by string) (string, error) {
	switch m.Mode {
	case "simulated":
		return "Simulated only: no device was contacted.", nil
	case "webhook":
	default:
		return "", errors.New("Remote actions are off. An admin can connect an MDM in Settings.")
	}
	u, err := validWebhook(m.URL)
	if err != nil {
		return "", err
	}
	tok, err := decToken(m.TokenEnc)
	if err != nil {
		return "", fmt.Errorf("Can't read the MDM token: %v", err)
	}
	body, _ := json.Marshal(map[string]any{
		"action": action, "requestedBy": by, "requestedAt": time.Now().UTC().Format(time.RFC3339),
		"device": map[string]string{"tag": dv.Tag, "type": typeName, "serial": dv.Serial, "ip": dv.IP},
	})
	req, _ := http.NewRequest("POST", u, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "DeviceDesk/1.0")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := hookClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("Couldn't reach the MDM: %v", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "", fmt.Errorf("The MDM refused the request (HTTP %d).", resp.StatusCode)
	}
	return fmt.Sprintf("Sent to MDM (HTTP %d).", resp.StatusCode), nil
}
