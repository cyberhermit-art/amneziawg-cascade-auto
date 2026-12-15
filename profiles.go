// Copyright (c) 2026 AACH
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Profile — один каскад (серверы RU + EU, и в трёхзвенном каскаде ещё выход EX)
// с данными для входа. В трёхзвенном каскаде EU — транзитный (средний) сервер.
type Profile struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	RU       ServerCfg `json:"ru"`
	EU       ServerCfg `json:"eu"`
	EX       ServerCfg `json:"ex"` // выход трёхзвенного каскада (пусто — каскад из двух серверов)
	RUSubnet string    `json:"ruSubnet,omitempty"`
	EUSubnet string    `json:"euSubnet,omitempty"`
	EXSubnet string    `json:"exSubnet,omitempty"`
	Created  string    `json:"created,omitempty"`
	Dir      string    `json:"dir,omitempty"` // папка профиля (фиксируется при смене IP сервера RU)
	// Резервные выходы (1.15): к ним переключается «узел выбора выхода» —
	// сервер RU в каскаде из двух серверов, транзит в каскаде из трёх.
	Exits []ExitCfg `json:"exits,omitempty"`
}

// ExitCfg — резервный выход: сервер и имя туннеля к нему на узле выбора выхода (awg2, awg3).
type ExitCfg struct {
	ServerCfg
	Iface string `json:"iface"`
}

// storedServer — как сервер лежит на диске: секреты зашифрованы.
type storedServer struct {
	Host   string `json:"host"`
	Port   int    `json:"port"`
	User   string `json:"user"`
	Secret string `json:"secret,omitempty"` // base64(protect(json{password,key,keyPass}))
	HasKey bool   `json:"hasKey,omitempty"`
}

type storedProfile struct {
	ID       string       `json:"id"`
	Name     string       `json:"name"`
	RU       storedServer `json:"ru"`
	EU       storedServer `json:"eu"`
	EX       storedServer `json:"ex,omitempty"`
	RUSubnet string       `json:"ruSubnet,omitempty"`
	EUSubnet string       `json:"euSubnet,omitempty"`
	EXSubnet string       `json:"exSubnet,omitempty"`
	Created  string       `json:"created,omitempty"`
	Dir      string       `json:"dir,omitempty"`
	Exits    []storedExit `json:"exits,omitempty"`
}

type storedExit struct {
	storedServer
	Iface string `json:"iface"`
}

type storeFile struct {
	Version  int             `json:"version"`
	Scheme   string          `json:"scheme"`
	Last     string          `json:"last,omitempty"`
	Profiles []storedProfile `json:"profiles"`
	// HostKeys — отпечатки SSH-ключей серверов («адрес:порт» → SHA256:…),
	// чтобы подмену сервера замечать и после перезапуска программы.
	HostKeys map[string]string `json:"hostKeys,omitempty"`
}

type secrets struct {
	Password string `json:"p,omitempty"`
	Key      string `json:"k,omitempty"`
	KeyPass  string `json:"kp,omitempty"`
}

var profMu sync.Mutex

func appDataDir() string {
	if d := os.Getenv("AWGC_DATA"); d != "" { // для тестов
		return d
	}
	base, err := os.UserConfigDir() // Windows: %APPDATA%
	if err != nil {
		home, _ := os.UserHomeDir()
		base = home
	}
	return filepath.Join(base, "AmneziaWG-Cascade")
}

func profilesPath() string { return filepath.Join(appDataDir(), "profiles.json") }

// ProfileDir — папка профиля в «Документах»: резервные копии и файлы клиентов.
func profileDir(p *Profile) string {
	if p.Dir != "" {
		return p.Dir
	}
	home, _ := os.UserHomeDir()
	base := filepath.Join(home, "Documents")
	if st, err := os.Stat(base); err != nil || !st.IsDir() {
		base = home
	}
	return filepath.Join(base, "AmneziaWG-Cascade", safeName(p.Name+"-"+p.RU.Host))
}

func safeName(s string) string {
	s = strings.Map(func(r rune) rune {
		if strings.ContainsRune(`<>:"/\|?*`, r) || r < 32 {
			return '_'
		}
		return r
	}, s)
	s = strings.Trim(s, " .")
	if s == "" {
		s = "cascade"
	}
	return s
}

func encodeServer(s ServerCfg) (storedServer, error) {
	sec, _ := json.Marshal(secrets{Password: s.Password, Key: s.Key, KeyPass: s.KeyPass})
	enc, err := protect(sec)
	if err != nil {
		return storedServer{}, err
	}
	return storedServer{Host: s.Host, Port: s.Port, User: s.User, Secret: base64.StdEncoding.EncodeToString(enc), HasKey: s.Key != ""}, nil
}

func decodeServer(st storedServer, role string) ServerCfg {
	s := ServerCfg{Role: role, Host: st.Host, Port: st.Port, User: st.User}
	if st.Secret != "" {
		if enc, err := base64.StdEncoding.DecodeString(st.Secret); err == nil {
			if plain, err := unprotect(enc); err == nil {
				var sec secrets
				if json.Unmarshal(plain, &sec) == nil {
					s.Password, s.Key, s.KeyPass = sec.Password, sec.Key, sec.KeyPass
				}
			}
		}
	}
	return s
}

func loadStore() (*storeFile, error) {
	b, err := os.ReadFile(profilesPath())
	if errors.Is(err, os.ErrNotExist) {
		return &storeFile{Version: 1, Scheme: secretScheme}, nil
	}
	if err != nil {
		return nil, err
	}
	var sf storeFile
	if err := json.Unmarshal(b, &sf); err != nil {
		return nil, errors.New("файл профилей повреждён: " + err.Error())
	}
	return &sf, nil
}

func saveStore(sf *storeFile) error {
	if err := os.MkdirAll(appDataDir(), 0o700); err != nil {
		return err
	}
	sf.Version, sf.Scheme = 1, secretScheme
	b, _ := json.MarshalIndent(sf, "", "  ")
	tmp := profilesPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, profilesPath())
}

func listProfiles() ([]Profile, string, error) {
	profMu.Lock()
	defer profMu.Unlock()
	sf, err := loadStore()
	if err != nil {
		return nil, "", err
	}
	var out []Profile
	for _, sp := range sf.Profiles {
		out = append(out, fromStored(sp))
	}
	sort.SliceStable(out, func(a, b int) bool { return strings.ToLower(out[a].Name) < strings.ToLower(out[b].Name) })
	return out, sf.Last, nil
}

func fromStored(sp storedProfile) Profile {
	return Profile{ID: sp.ID, Name: sp.Name, RU: decodeServer(sp.RU, "RU"), EU: decodeServer(sp.EU, "EU"), EX: decodeServer(sp.EX, "EX"),
		RUSubnet: sp.RUSubnet, EUSubnet: sp.EUSubnet, EXSubnet: sp.EXSubnet, Created: sp.Created, Dir: sp.Dir, Exits: decodeExits(sp.Exits)}
}

func decodeExits(se []storedExit) []ExitCfg {
	var out []ExitCfg
	for _, e := range se {
		out = append(out, ExitCfg{ServerCfg: decodeServer(e.storedServer, "RX"), Iface: e.Iface})
	}
	return out
}

func encodeExits(es []ExitCfg) ([]storedExit, error) {
	var out []storedExit
	for _, e := range es {
		s, err := encodeServer(e.ServerCfg)
		if err != nil {
			return nil, err
		}
		out = append(out, storedExit{storedServer: s, Iface: e.Iface})
	}
	return out, nil
}

// setProfileExits меняет только список резервных выходов профиля.
func setProfileExits(id string, exits []ExitCfg) error {
	profMu.Lock()
	defer profMu.Unlock()
	sf, err := loadStore()
	if err != nil {
		return err
	}
	for i := range sf.Profiles {
		if sf.Profiles[i].ID == id {
			se, err := encodeExits(exits)
			if err != nil {
				return err
			}
			sf.Profiles[i].Exits = se
			return saveStore(sf)
		}
	}
	return errors.New("профиль не найден")
}

func getProfile(id string) (*Profile, error) {
	ps, _, err := listProfiles()
	if err != nil {
		return nil, err
	}
	for i := range ps {
		if ps[i].ID == id {
			return &ps[i], nil
		}
	}
	return nil, errors.New("профиль не найден")
}

// saveProfile создаёт или обновляет профиль. Пустые пароль/ключ при
// обновлении означают «оставить прежние».
func saveProfile(p Profile) (*Profile, error) {
	profMu.Lock()
	defer profMu.Unlock()
	sf, err := loadStore()
	if err != nil {
		return nil, err
	}
	p.Name = strings.TrimSpace(p.Name)
	for _, sv := range []*ServerCfg{&p.RU, &p.EU, &p.EX} {
		if sv.User == "" {
			sv.User = "root"
		}
		if sv.Port == 0 {
			sv.Port = 22
		}
	}
	if p.Name == "" {
		p.Name = "Каскад " + p.RU.Host
	}
	idx := -1
	for i, sp := range sf.Profiles {
		if (p.ID != "" && sp.ID == p.ID) || (p.ID == "" && sp.RU.Host == p.RU.Host && sp.RU.Port == p.RU.Port) {
			idx = i
			break
		}
	}
	if idx >= 0 {
		old := fromStored(sf.Profiles[idx])
		p.ID = old.ID
		if p.Created == "" {
			p.Created = old.Created
		}
		if p.Dir == "" {
			p.Dir = old.Dir
		}
		if p.Dir == "" && old.RU.Host != p.RU.Host {
			// папка профиля называется по адресу RU — при смене адреса оставляем прежнюю
			p.Dir = profileDir(&old)
		}
		keepSecrets(&p.RU, old.RU)
		keepSecrets(&p.EU, old.EU)
		keepSecrets(&p.EX, old.EX)
		if p.RUSubnet == "" {
			p.RUSubnet = old.RUSubnet
		}
		if p.EUSubnet == "" {
			p.EUSubnet = old.EUSubnet
		}
		if p.EXSubnet == "" && p.EX.Host != "" {
			p.EXSubnet = old.EXSubnet
		}
	} else {
		b := make([]byte, 6)
		_, _ = rand.Read(b)
		p.ID = hex.EncodeToString(b)
		p.Created = time.Now().Format("2006-01-02 15:04")
	}
	ru, err := encodeServer(p.RU)
	if err != nil {
		return nil, err
	}
	ex := storedServer{}
	if p.EX.Host != "" {
		var err error
		if ex, err = encodeServer(p.EX); err != nil {
			return nil, err
		}
	}
	eu, err := encodeServer(p.EU)
	if err != nil {
		return nil, err
	}
	sp := storedProfile{ID: p.ID, Name: p.Name, RU: ru, EU: eu, EX: ex, RUSubnet: p.RUSubnet, EUSubnet: p.EUSubnet, EXSubnet: p.EXSubnet, Created: p.Created, Dir: p.Dir}
	if idx >= 0 {
		sp.Exits = sf.Profiles[idx].Exits // резервные выходы меняет только setProfileExits
		p.Exits = decodeExits(sp.Exits)
	}
	if idx >= 0 {
		sf.Profiles[idx] = sp
	} else {
		sf.Profiles = append(sf.Profiles, sp)
	}
	sf.Last = p.ID
	if err := saveStore(sf); err != nil {
		return nil, err
	}
	return &p, nil
}

func keepSecrets(n *ServerCfg, old ServerCfg) {
	if n.Password == "" && n.Key == "" {
		n.Password, n.Key, n.KeyPass = old.Password, old.Key, old.KeyPass
		return
	}
	// Новый пароль без ключа не стирает сохранённый ключ: на сервере может быть
	// включён вход только по ключу («Вход на серверы»), и без ключа программа
	// потеряла бы доступ. Ключ пробуется первым, пароль — следом.
	if n.Key == "" && old.Key != "" && n.Host == old.Host {
		n.Key, n.KeyPass = old.Key, old.KeyPass
	}
}

func deleteProfile(id string) error {
	profMu.Lock()
	defer profMu.Unlock()
	sf, err := loadStore()
	if err != nil {
		return err
	}
	out := sf.Profiles[:0]
	for _, sp := range sf.Profiles {
		if sp.ID != id {
			out = append(out, sp)
		}
	}
	sf.Profiles = out
	if sf.Last == id {
		sf.Last = ""
	}
	return saveStore(sf)
}

func setLastProfile(id string) {
	profMu.Lock()
	defer profMu.Unlock()
	if sf, err := loadStore(); err == nil && sf.Last != id {
		sf.Last = id
		_ = saveStore(sf)
	}
}

// publicProfile — профиль для интерфейса, без секретов.
type publicProfile struct {
	ID       string       `json:"id"`
	Name     string       `json:"name"`
	RUHost   string       `json:"ruHost"`
	RUPort   int          `json:"ruPort"`
	RUUser   string       `json:"ruUser"`
	RUHasKey bool         `json:"ruHasKey"`
	EUHost   string       `json:"euHost"`
	EUPort   int          `json:"euPort"`
	EUUser   string       `json:"euUser"`
	EUHasKey bool         `json:"euHasKey"`
	EXHost   string       `json:"exHost"`
	EXPort   int          `json:"exPort"`
	EXUser   string       `json:"exUser"`
	EXHasKey bool         `json:"exHasKey"`
	Created  string       `json:"created"`
	Exits    []publicExit `json:"exits"`
}

type publicExit struct {
	Host  string `json:"host"`
	Iface string `json:"iface"`
}

func toPublic(p Profile) publicProfile {
	return publicProfile{ID: p.ID, Name: p.Name, RUHost: p.RU.Host, RUPort: p.RU.Port, RUUser: p.RU.User, RUHasKey: p.RU.Key != "",
		EUHost: p.EU.Host, EUPort: p.EU.Port, EUUser: p.EU.User, EUHasKey: p.EU.Key != "",
		EXHost: p.EX.Host, EXPort: p.EX.Port, EXUser: p.EX.User, EXHasKey: p.EX.Key != "", Created: p.Created, Exits: publicExits(p.Exits)}
}

func publicExits(es []ExitCfg) []publicExit {
	out := []publicExit{}
	for _, e := range es {
		out = append(out, publicExit{Host: e.Host, Iface: e.Iface})
	}
	return out
}

// knownHostKey — запомненный отпечаток ключа сервера ("" — ещё не подключались).
func knownHostKey(addr string) string {
	profMu.Lock()
	defer profMu.Unlock()
	sf, err := loadStore()
	if err != nil {
		return ""
	}
	return sf.HostKeys[addr]
}

// setHostKey запоминает отпечаток ключа сервера; fp == "" — забыть.
func setHostKey(addr, fp string) error {
	profMu.Lock()
	defer profMu.Unlock()
	sf, err := loadStore()
	if err != nil {
		return err
	}
	if sf.HostKeys == nil {
		sf.HostKeys = map[string]string{}
	}
	if fp == "" {
		delete(sf.HostKeys, addr)
	} else {
		sf.HostKeys[addr] = fp
	}
	return saveStore(sf)
}
