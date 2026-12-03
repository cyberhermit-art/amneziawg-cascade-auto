// Copyright (c) 2026 AACH
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"golang.org/x/crypto/blake2b"
)

// minisignFixture подписывает msg в формате minisign своим ключом.
func minisignFixture(t *testing.T, msg []byte, trusted string, prehash bool) (pub string, sig []byte) {
	t.Helper()
	pk, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyID := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	pub = base64.StdEncoding.EncodeToString(append(append([]byte("Ed"), keyID...), pk...))
	alg, data := []byte("Ed"), msg
	if prehash {
		h := blake2b.Sum512(msg)
		alg, data = []byte("ED"), h[:]
	}
	s := ed25519.Sign(sk, data)
	g := ed25519.Sign(sk, append(append([]byte{}, s...), trusted...))
	line := base64.StdEncoding.EncodeToString(append(append(alg, keyID...), s...))
	return pub, []byte("untrusted comment: test\n" + line + "\ntrusted comment: " + trusted + "\n" + base64.StdEncoding.EncodeToString(g) + "\n")
}

func TestVerifyMinisign(t *testing.T) {
	msg := []byte("#!/bin/bash\nSCRIPT_VERSION=\"6.3.12\"\n")
	tc := "amneziawg-installer v6.3.12 manage_amneziawg.sh"
	for _, pre := range []bool{true, false} {
		pub, sig := minisignFixture(t, msg, tc, pre)
		got, err := verifyMinisign(pub, msg, sig)
		if err != nil || got != tc {
			t.Fatalf("prehash=%v: %q %v", pre, got, err)
		}
		if _, err := verifyMinisign(pub, append([]byte{}, append(msg, ' ')...), sig); err == nil {
			t.Fatal("изменённый файл принят")
		}
		bad := strings.Replace(string(sig), "v6.3.12", "v9.9.99", 1)
		if _, err := verifyMinisign(pub, msg, []byte(bad)); err == nil {
			t.Fatal("подменённый trusted comment принят")
		}
		other, _ := minisignFixture(t, msg, tc, pre)
		if _, err := verifyMinisign(other, msg, sig); err == nil {
			t.Fatal("подпись чужим ключом принята")
		}
	}
	if _, err := verifyMinisign(installerPubKey, msg, []byte("garbage")); err == nil {
		t.Fatal("мусор вместо подписи принят")
	}
}

func TestTrustedTag(t *testing.T) {
	if v := trustedTag("amneziawg-installer v6.3.12 awg_common.sh", "awg_common.sh"); v != "6.3.12" {
		t.Fatal(v)
	}
	if v := trustedTag("amneziawg-installer v6.3.12 manage_amneziawg.sh", "awg_common.sh"); v != "" {
		t.Fatal("чужое имя файла принято")
	}
}

func TestCmpVer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		r    int
	}{{"6.3.12", "6.3.2", 1}, {"6.3.1", "6.3.12", -1}, {"6.3", "6.3.0", 0}, {"5.37.0", "6.0.0", -1}} {
		if got := cmpVer(c.a, c.b); got != c.r {
			t.Errorf("%s vs %s = %d", c.a, c.b, got)
		}
	}
}

func TestKmodFix(t *testing.T) {
	for v, want := range map[string]bool{
		"3.1.20261113-02": true, "3.1.20261113-2": true, "3.1.20261120": true, "4.0.20270101": true,
		"3.1.20261113": false, "3.1.20261113-01": false, "3.1.20260814": false, "1.0.20260725": false, "": false, "abc": false,
	} {
		if kmodHas233Fix(v) != want {
			t.Errorf("%q: want %v", v, want)
		}
	}
}

func TestParseAWGState(t *testing.T) {
	base := func() map[string]string {
		return map[string]string{"MGRF": "1", "MGR": "6.3.1", "MGRCYR": "1700", "DKMS": "install ok installed|1.0.20261113-1", "HOLD": ""}
	}
	kv := base()
	kv["KL"], kv["KD"] = "3.1.20260814", "3.1.20260814"
	if s := parseAWGState(kv); s.KState != "apt" || s.Manage != "6.3.1" || s.En {
		t.Fatalf("%+v", s)
	}
	kv["HOLD"] = "amneziawg-dkms"
	if s := parseAWGState(kv); s.KState != "force" {
		t.Fatalf("hold: %+v", s)
	}
	kv = base()
	kv["KL"], kv["KD"] = "3.1.20260814", "3.1.20261113-02"
	if s := parseAWGState(kv); s.KState != "reboot" || s.KmodNew != "3.1.20261113-02" {
		t.Fatalf("reboot: %+v", s)
	}
	kv["KL"] = "3.1.20261113-02"
	if s := parseAWGState(kv); s.KState != "ok" {
		t.Fatalf("ok: %+v", s)
	}
	kv = base()
	kv["KL"], kv["KD"], kv["DKMS"] = "1.0.20260725", "1.0.20260725", ""
	if s := parseAWGState(kv); s.KState != "force" {
		t.Fatalf("2.0: %+v", s)
	}
	kv = base()
	kv["MGRCYR"], kv["MGR"] = "0", ""
	if s := parseAWGState(kv); s.KState != "none" || !s.En || s.Manage != "" {
		t.Fatalf("none/en: %+v", s)
	}
}
