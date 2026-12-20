// Copyright (c) 2026 AACH
// SPDX-License-Identifier: MIT

package main

// Блокировка рекламы и трекеров в DNS (полная версия, «Эксперименты»): dnsmasq
// со списком HaGeZi на сервере RU, DNS-запросы пользователей перенаправляются в
// него — файлы подключения не меняются. Логика — assets/awgc-adblock.sh.

import (
	_ "embed"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

//go:embed assets/awgc-adblock.sh
var adblockScript []byte

const (
	adblockPath  = "/root/awg/awgc-adblock.sh"
	adblockAllow = "/root/awg/awgc-adblock-allow.txt"
)

type adblockReq struct {
	ID     string `json:"id"`
	Enable bool   `json:"enable"`
	Level  string `json:"level"` // light | normal
	Allow  string `json:"allow"` // домены-исключения, по одному на строку
	Save   bool   `json:"save"`  // только сохранить исключения
}

var adDomainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// parseAllow: домены из текста (строки, пробелы, запятые), без «http://» и путей.
func parseAllow(s string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == '\n' || r == '\r' || r == ' ' || r == ',' || r == ';' || r == '\t' }) {
		f = strings.TrimPrefix(strings.TrimPrefix(f, "https://"), "http://")
		if i := strings.IndexAny(f, "/:?"); i >= 0 {
			f = f[:i]
		}
		f = strings.TrimPrefix(strings.Trim(f, "."), "*.")
		if f == "" || seen[f] {
			continue
		}
		if !adDomainRe.MatchString(f) || len(f) > 253 {
			return nil, fmt.Errorf("«%s» — не похоже на домен (пример: example.com)", f)
		}
		seen[f] = true
		out = append(out, f)
	}
	if len(out) > 1000 {
		return nil, errors.New("слишком много исключений (больше 1000)")
	}
	return out, nil
}

func handleAdblockGet(m *mctx, _ adblockReq) (any, error) {
	c := getConn(m.p, "RU")
	if err := c.upload(adblockPath, adblockScript, "700"); err != nil {
		return nil, fmt.Errorf("сервер RU: %v", err)
	}
	out, _, _, err := m.ruCmd(`bash `+adblockPath+` status; echo "@@ALLOWLIST"; cat `+adblockAllow+` 2>/dev/null`, nil, time.Minute)
	if err != nil {
		return nil, err
	}
	head, allow, _ := strings.Cut(out, "@@ALLOWLIST")
	kv := kvLines(head)
	return map[string]any{
		"enabled": kv["ON"] == "1", "active": kv["ACTIVE"] == "active", "level": kv["LEVEL"], "mode": kv["MODE"],
		"domains": atoi(kv["DOMAINS"]), "updated": atoi(kv["UPDATED"]), "allow": strings.TrimSpace(allow),
	}, nil
}

func handleAdblockSet(m *mctx, r adblockReq) (any, error) {
	c := getConn(m.p, "RU")
	if err := c.upload(adblockPath, adblockScript, "700"); err != nil {
		return nil, fmt.Errorf("сервер RU: %v", err)
	}
	if !r.Enable {
		out, se, _, err := m.ruCmd(`bash `+adblockPath+` disable 2>&1`, nil, 2*time.Minute)
		if err != nil {
			return nil, err
		}
		if !strings.Contains(out, "@@OK") {
			return nil, fmt.Errorf("сервер RU: %s", tail(se+out, 3))
		}
		logLine(fmt.Sprintf("[Реклама] «%s»: блокировка выключена", m.p.Name))
		return handleAdblockGet(m, r)
	}
	allow, err := parseAllow(r.Allow)
	if err != nil {
		return nil, err
	}
	if err := c.upload(adblockAllow, []byte(strings.Join(allow, "\n")+"\n"), "600"); err != nil {
		return nil, fmt.Errorf("сервер RU: %v", err)
	}
	level := "normal"
	if r.Level == "light" {
		level = "light"
	}
	cmd := `bash ` + adblockPath + ` enable ` + level + ` 2>&1`
	if r.Save {
		cmd = `bash ` + adblockPath + ` apply 2>&1`
	}
	out, se, _, err := m.ruCmd(cmd, nil, 6*time.Minute)
	if err != nil {
		return nil, err
	}
	if !strings.Contains(out, "@@OK") {
		return nil, fmt.Errorf("сервер RU: %s", tail(se+out, 3))
	}
	logLine(fmt.Sprintf("[Реклама] «%s»: блокировка включена (%s, исключений %d)", m.p.Name, level, len(allow)))
	res, err := handleAdblockGet(m, r)
	if mm, ok := res.(map[string]any); ok && err == nil {
		kv := kvLines(out)
		mm["testAd"], mm["testOk"] = kv["TESTAD"], kv["TESTOK"]
	}
	return res, err
}

func registerAdblock(mux *http.ServeMux) {
	mux.HandleFunc("/api/m/adblock-get", papi(handleAdblockGet))
	mux.HandleFunc("/api/m/adblock-set", papi(handleAdblockSet))
}
