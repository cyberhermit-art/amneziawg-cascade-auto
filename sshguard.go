// Copyright (c) 2026 AACH
// SPDX-License-Identifier: MIT

package main

// «Вход на серверы» (полная версия, вкладка «Сервер»): сколько ботов стучится
// в SSH и в закрытые порты, кто входил на сервер, и защита — вход по SSH только
// по ключу и fail2ban. Логика на сервере — assets/awgc-guard.sh.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

//go:embed assets/awgc-guard.sh
var guardScript []byte

const guardPath = "/root/awg/awgc-guard.sh"

type guardReq struct {
	ID     string `json:"id"`
	Target string `json:"target"`
	Enable bool   `json:"enable"`
}

type ipCount struct {
	IP      string `json:"ip"`
	Count   int    `json:"count"`
	Country string `json:"country,omitempty"`
}

type portCount struct {
	Port  string `json:"port"`
	Count int    `json:"count"`
}

type sshLogin struct {
	Time    int64  `json:"time"`
	User    string `json:"user"`
	IP      string `json:"ip"`
	Method  string `json:"method"`
	Country string `json:"country,omitempty"`
}

type guardRow struct {
	Role     string      `json:"role"`
	Error    string      `json:"error,omitempty"`
	Now      int64       `json:"now"`
	Since    int64       `json:"since"` // начало журнала на сервере: если позже недели — данные неполные
	F24      int         `json:"f24"`   // неудачных подключений к SSH за сутки
	F7       int         `json:"f7"`
	U7       int         `json:"u7"` // разных адресов за неделю
	IPs      []ipCount   `json:"ips"`
	Logins   []sshLogin  `json:"logins"`
	Password bool        `json:"password"` // sshd принимает пароли
	RootPass bool        `json:"rootPass"` // root входит по паролю
	DropIn   bool        `json:"dropIn"`   // вход только по ключу включён программой
	SSHPort  string      `json:"sshPort"`
	F2B      string      `json:"f2b"` // active | inactive | none
	Banned   int         `json:"banned"`
	BanTotal int         `json:"banTotal"`
	UFWLog   string      `json:"ufwLog"`
	B24      int         `json:"b24"` // пакетов, отброшенных UFW, за сутки
	B7       int         `json:"b7"`
	BU7      int         `json:"bu7"`
	Ports    []portCount `json:"ports"`
	HasKey   bool        `json:"hasKey"` // в профиле есть SSH-ключ для этого сервера
}

func atoi(s string) int { n, _ := strconv.Atoi(strings.TrimSpace(s)); return n }

// parseGuard разбирает вывод `awgc-guard.sh stats`.
func parseGuard(role, out string) guardRow {
	r := guardRow{Role: role, IPs: []ipCount{}, Logins: []sshLogin{}, Ports: []portCount{}}
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "@@") {
			continue
		}
		k, v, _ := strings.Cut(strings.TrimPrefix(l, "@@"), " ")
		v = strings.TrimSpace(v)
		f := strings.Fields(v)
		switch k {
		case "NOW":
			r.Now = int64(atoi(v))
		case "SINCE":
			r.Since = int64(atoi(v))
		case "F24":
			r.F24 = atoi(v)
		case "F7":
			r.F7 = atoi(v)
		case "U7":
			r.U7 = atoi(v)
		case "IP":
			if len(f) == 2 {
				r.IPs = append(r.IPs, ipCount{IP: f[1], Count: atoi(f[0])})
			}
		case "OK":
			if len(f) >= 4 {
				r.Logins = append(r.Logins, sshLogin{Time: int64(atoi(f[0])), User: f[1], IP: f[2], Method: f[3]})
			}
		case "PA":
			r.Password = v != "no"
		case "PRL":
			r.RootPass = v == "yes"
		case "DROPIN":
			r.DropIn = v == "1"
		case "SSHPORT":
			r.SSHPort = v
		case "F2B":
			r.F2B = v
		case "BANNED":
			r.Banned = atoi(v)
		case "BANTOTAL":
			r.BanTotal = atoi(v)
		case "UFWLOG":
			r.UFWLog = v
		case "B24":
			r.B24 = atoi(v)
		case "B7":
			r.B7 = atoi(v)
		case "BU7":
			r.BU7 = atoi(v)
		case "PORT":
			if len(f) == 2 {
				r.Ports = append(r.Ports, portCount{Port: f[1], Count: atoi(f[0])})
			}
		}
	}
	if r.F2B == "" {
		r.F2B = "none"
	}
	// новые входы — сверху
	sort.SliceStable(r.Logins, func(a, b int) bool { return r.Logins[a].Time > r.Logins[b].Time })
	return r
}

// ---------- страны адресов (ip-api.com, бесплатный пакетный запрос) ----------

var (
	geoMu    sync.Mutex
	geoCache = map[string]string{}
)

func countries(ips []string) map[string]string {
	geoMu.Lock()
	var need []string
	for _, ip := range ips {
		if _, ok := geoCache[ip]; !ok && net.ParseIP(ip) != nil && len(need) < 100 {
			need = append(need, ip)
		}
	}
	geoMu.Unlock()
	if len(need) > 0 {
		body, _ := json.Marshal(need)
		c := &http.Client{Timeout: 8 * time.Second}
		if resp, err := c.Post("http://ip-api.com/batch?fields=query,countryCode,country", "application/json", bytes.NewReader(body)); err == nil {
			var res []struct{ Query, CountryCode, Country string }
			if resp.StatusCode == 200 && json.NewDecoder(resp.Body).Decode(&res) == nil {
				geoMu.Lock()
				for _, x := range res {
					if x.CountryCode != "" {
						geoCache[x.Query] = x.CountryCode + " · " + x.Country
					}
				}
				geoMu.Unlock()
			}
			resp.Body.Close()
		}
	}
	out := map[string]string{}
	geoMu.Lock()
	for _, ip := range ips {
		out[ip] = geoCache[ip]
	}
	geoMu.Unlock()
	return out
}

// ---------- обзор ----------

func handleGuardGet(m *mctx, _ guardReq) (any, error) {
	roles := secServers(m.p)
	rows := make([]guardRow, len(roles))
	var wg sync.WaitGroup
	for i, role := range roles {
		wg.Add(1)
		go func(i int, role string) {
			defer wg.Done()
			c := getConn(m.p, role)
			if err := c.upload(guardPath, guardScript, "700"); err != nil {
				rows[i] = guardRow{Role: role, Error: err.Error()}
				return
			}
			out, se, _, err := c.lockedRun(`bash `+guardPath+` stats`, nil, time.Minute)
			if err != nil {
				rows[i] = guardRow{Role: role, Error: err.Error()}
				return
			}
			if !strings.Contains(out, "@@NOW") {
				rows[i] = guardRow{Role: role, Error: tail(se+out, 2)}
				return
			}
			rows[i] = parseGuard(role, out)
			rows[i].HasKey = cfgOf(m.p, role).Key != ""
		}(i, role)
	}
	wg.Wait()
	var ips []string
	for _, r := range rows {
		for _, x := range r.IPs {
			ips = append(ips, x.IP)
		}
		for _, x := range r.Logins {
			ips = append(ips, x.IP)
		}
	}
	geo := countries(ips)
	for i := range rows {
		for j := range rows[i].IPs {
			rows[i].IPs[j].Country = geo[rows[i].IPs[j].IP]
		}
		for j := range rows[i].Logins {
			rows[i].Logins[j].Country = geo[rows[i].Logins[j].IP]
		}
	}
	return map[string]any{"rows": rows}, nil
}

// ---------- ключ SSH ----------

// newSSHKey — новый ключ ed25519 в формате OpenSSH (PEM).
func newSSHKey(comment string) (string, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	b, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(b)), nil
}

func parseKey(key, pass string) (ssh.Signer, error) {
	if pass != "" {
		return ssh.ParsePrivateKeyWithPassphrase([]byte(key), []byte(pass))
	}
	return ssh.ParsePrivateKey([]byte(key))
}

// profileKey — ключ для сервера role: его собственный; иначе ключ другого сервера
// профиля (без пароля), чтобы у каскада был один файл ключа; иначе новый.
func profileKey(p *Profile, role string) (key, pass string, created bool, err error) {
	if s := cfgOf(p, role); s.Key != "" {
		return s.Key, s.KeyPass, false, nil
	}
	for _, s := range []ServerCfg{p.RU, p.EU, p.EX} {
		if s.Key != "" && s.KeyPass == "" {
			return s.Key, "", false, nil
		}
	}
	k, err := newSSHKey("amneziawg-cascade " + safeName(p.Name))
	return k, "", true, err
}

// keyLogin проверяет вход на сервер только по ключу — новым подключением.
func keyLogin(p *Profile, role, key, pass string) error {
	cfg := cfgOf(p, role)
	cfg.Role, cfg.Password, cfg.Key, cfg.KeyPass = role, "", key, pass
	r := NewRemote(cfg, func(string) {})
	if role == "EX" {
		r.SetJump(p.EU)
	}
	defer r.Close()
	if err := r.Connect(); err != nil {
		return err
	}
	_, _, code, err := r.Output2("true", nil, 20*time.Second)
	if err == nil && code != 0 {
		err = fmt.Errorf("код %d", code)
	}
	return err
}

func setRoleKey(p *Profile, role, key, pass string) {
	switch role {
	case "EU":
		p.EU.Key, p.EU.KeyPass = key, pass
	case "EX":
		p.EX.Key, p.EX.KeyPass = key, pass
	default:
		p.RU.Key, p.RU.KeyPass = key, pass
	}
}

func handleGuardKeyOnly(m *mctx, r guardReq) (any, error) {
	role, err := roleOf(r.Target)
	if err != nil {
		return nil, err
	}
	c, err := serverConn(m.p, role)
	if err != nil {
		return nil, err
	}
	if err := c.upload(guardPath, guardScript, "700"); err != nil {
		return nil, fmt.Errorf("сервер %s: %v", role, err)
	}
	if !r.Enable {
		out, se, _, err := c.lockedRun(`bash `+guardPath+` keyonly-off 2>&1`, nil, time.Minute)
		if err != nil {
			return nil, fmt.Errorf("сервер %s: %v", role, err)
		}
		if !strings.Contains(out, "@@OK") {
			return nil, fmt.Errorf("сервер %s: %s", role, tail(se+out, 3))
		}
		logLine(fmt.Sprintf("[SSH] «%s»: сервер %s — вход по паролю снова разрешён", m.p.Name, role))
		return map[string]any{"ok": true}, nil
	}
	if cfgOf(m.p, role).Password == "" && cfgOf(m.p, role).Key == "" {
		return nil, errors.New("в профиле нет данных для входа")
	}
	key, pass, created, err := profileKey(m.p, role)
	if err != nil {
		return nil, err
	}
	signer, err := parseKey(key, pass)
	if err != nil {
		return nil, fmt.Errorf("SSH-ключ из профиля не читается: %v", err)
	}
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " amneziawg-cascade"
	// 1. Открытый ключ — в authorized_keys пользователя, под которым входит программа.
	out, se, _, err := c.lockedRun(`umask 077; read -r K; mkdir -p ~/.ssh; touch ~/.ssh/authorized_keys
grep -qxF "$K" ~/.ssh/authorized_keys || printf '%s\n' "$K" >> ~/.ssh/authorized_keys; echo @@OK`, []byte(pub+"\n"), 30*time.Second)
	if err != nil || !strings.Contains(out, "@@OK") {
		return nil, fmt.Errorf("сервер %s: не удалось добавить ключ: %v %s", role, err, tail(se+out, 2))
	}
	// 2. Вход по ключу должен работать до того, как отключим пароли.
	if err := keyLogin(m.p, role, key, pass); err != nil {
		return nil, fmt.Errorf("сервер %s: вход по ключу не заработал (%v) — вход по паролю оставлен как был", role, err)
	}
	// 3. Ключ — в профиль (пароль остаётся там же: пригодится, если пароли снова включат).
	np := *m.p
	setRoleKey(&np, role, key, pass)
	if _, err := saveProfile(np); err != nil {
		return nil, fmt.Errorf("ключ работает, но профиль не сохранился: %v — вход по паролю оставлен", err)
	}
	// 4. Отключаем пароли и проверяем ещё раз; не вышло — возвращаем как было.
	out, se, _, err = c.lockedRun(`bash `+guardPath+` keyonly-on 2>&1`, nil, time.Minute)
	if err != nil {
		return nil, fmt.Errorf("сервер %s: %v", role, err)
	}
	if !strings.Contains(out, "@@OK") {
		return nil, fmt.Errorf("сервер %s: %s", role, tail(se+out, 3))
	}
	if err := keyLogin(&np, role, key, pass); err != nil {
		_, _, _, _ = c.lockedRun(`bash `+guardPath+` keyonly-off`, nil, time.Minute)
		return nil, fmt.Errorf("сервер %s: после отключения паролей вход по ключу не прошёл (%v) — вход по паролю возвращён", role, err)
	}
	pa := kvLines(out)["PA"]
	logLine(fmt.Sprintf("[SSH] «%s»: сервер %s — вход только по ключу (PasswordAuthentication %s)", m.p.Name, role, pa))
	return map[string]any{"ok": true, "created": created, "password": pa}, nil
}

func handleGuardKeyExport(m *mctx, r guardReq) (any, error) {
	role, err := roleOf(r.Target)
	if err != nil {
		return nil, err
	}
	s := cfgOf(m.p, role)
	if s.Key == "" {
		return nil, errors.New("в профиле нет SSH-ключа для этого сервера")
	}
	pub := ""
	if signer, err := parseKey(s.Key, s.KeyPass); err == nil {
		pub = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " amneziawg-cascade"
	}
	logLine(fmt.Sprintf("[SSH] «%s»: ключ сервера %s сохранён на компьютер", m.p.Name, role))
	return map[string]any{"key": s.Key, "pub": pub, "file": safeName(m.p.Name) + "-ssh.key", "passphrase": s.KeyPass != ""}, nil
}

// ---------- fail2ban ----------

func handleGuardF2B(m *mctx, r guardReq) (any, error) {
	role, err := roleOf(r.Target)
	if err != nil {
		return nil, err
	}
	c, err := serverConn(m.p, role)
	if err != nil {
		return nil, err
	}
	if err := c.upload(guardPath, guardScript, "700"); err != nil {
		return nil, fmt.Errorf("сервер %s: %v", role, err)
	}
	cmd := `bash ` + guardPath + ` f2b-off 2>&1`
	if r.Enable {
		// серверы каскада друг друга не банят (выход обслуживается через транзит)
		var ign []string
		for _, s := range []ServerCfg{m.p.RU, m.p.EU, m.p.EX} {
			if ip := net.ParseIP(strings.TrimSpace(s.Host)); ip != nil && ip.To4() != nil {
				ign = append(ign, ip.String())
			}
		}
		for _, e := range m.p.Exits {
			if ip := net.ParseIP(strings.TrimSpace(e.Host)); ip != nil && ip.To4() != nil {
				ign = append(ign, ip.String())
			}
		}
		cmd = `bash ` + guardPath + ` f2b-on ` + strings.Join(ign, " ") + ` 2>&1`
	}
	out, se, _, err := c.lockedRun(cmd, nil, 8*time.Minute)
	if err != nil {
		return nil, fmt.Errorf("сервер %s: %v", role, err)
	}
	if !strings.Contains(out, "@@OK") {
		return nil, fmt.Errorf("сервер %s: %s", role, tail(se+out, 3))
	}
	logLine(fmt.Sprintf("[SSH] «%s»: сервер %s — fail2ban %s", m.p.Name, role, map[bool]string{true: "включён", false: "выключен"}[r.Enable]))
	return map[string]any{"ok": true}, nil
}

func registerGuard(mux *http.ServeMux) {
	mux.HandleFunc("/api/m/guard-get", papi(handleGuardGet))
	mux.HandleFunc("/api/m/guard-keyonly", papi(handleGuardKeyOnly))
	mux.HandleFunc("/api/m/guard-key-export", papi(handleGuardKeyExport))
	mux.HandleFunc("/api/m/guard-f2b", papi(handleGuardF2B))
}
