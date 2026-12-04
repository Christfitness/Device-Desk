// Device Desk
// Copyright (c) 2026 Daniel S. Cahill <Christ.fitness23@gmail.com>
// Licensed under the MIT License. See LICENSE in the project root.

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// loadOrCreateCert uses tls\cert.pem + tls\key.pem from the data folder. If they
// don't exist it makes a self-signed certificate for this PC's names and IPs.
// Replace both files with a certificate from your IT team to remove the browser warning.
func loadOrCreateCert(dir string) (*tls.Config, string, error) {
	d := filepath.Join(dir, "tls")
	os.MkdirAll(d, 0700)
	cf, kf := filepath.Join(d, "cert.pem"), filepath.Join(d, "key.pem")
	if _, err := os.Stat(cf); err != nil {
		if err := makeCert(cf, kf); err != nil {
			return nil, "", err
		}
	}
	cert, err := tls.LoadX509KeyPair(cf, kf)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(cert.Certificate[0])
	fp := strings.ToUpper(hex.EncodeToString(sum[:]))
	var parts []string
	for i := 0; i < len(fp); i += 2 {
		parts = append(parts, fp[i:i+2])
	}
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}, strings.Join(parts, ":"), nil
}

func makeCert(cf, kf string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	t := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Device Desk on " + host, Organization: []string{"Device Desk (self-signed)"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	if host != "" {
		t.DNSNames = append(t.DNSNames, host)
	}
	t.IPAddresses = append(t.IPAddresses, localIPs()...)
	der, err := x509.CreateCertificate(rand.Reader, &t, &t, &key.PublicKey, key)
	if err != nil {
		return err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(kf, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0600); err != nil {
		return err
	}
	return os.WriteFile(cf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644)
}

func localIPs() []net.IP {
	var out []net.IP
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && !n.IP.IsLinkLocalUnicast() {
				out = append(out, n.IP)
			}
		}
	}
	return out
}
