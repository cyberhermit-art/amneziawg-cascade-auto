// Copyright (c) 2026 AACH
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestValidate(t *testing.T) {
	srv := func(h string) ServerCfg { return ServerCfg{Host: h, Password: "x"} }
	cases := []struct {
		name string
		in   JobInput
		err  string // часть текста ошибки; "" — без ошибки
	}{
		{"два сервера по умолчанию", JobInput{RU: srv("1.1.1.1"), EU: srv("2.2.2.2")}, ""},
		{"нет адреса EU", JobInput{RU: srv("1.1.1.1"), EU: ServerCfg{Password: "x"}}, "не указан IP-адрес сервера EU"},
		{"нет пароля и ключа", JobInput{RU: srv("1.1.1.1"), EU: ServerCfg{Host: "2.2.2.2"}}, "укажите пароль или SSH-ключ"},
		{"один и тот же сервер", JobInput{RU: srv("1.1.1.1"), EU: srv(" 1.1.1.1 ")}, "одинаковый адрес"},
		{"неверный порт", JobInput{RU: srv("1.1.1.1"), EU: ServerCfg{Host: "2.2.2.2", Port: 70000, Password: "x"}}, "неверный порт SSH"},
		{"неизвестный протокол", JobInput{RU: srv("1.1.1.1"), EU: srv("2.2.2.2"), Protocol: "9"}, "неизвестная версия протокола"},
		{"подсети пересекаются", JobInput{RU: srv("1.1.1.1"), EU: srv("2.2.2.2"), RUSubnet: "10.0.0.1/16", EUSubnet: "10.0.5.1/24"}, "пересекаются"},
		{"подсеть с мусором", JobInput{RU: srv("1.1.1.1"), EU: srv("2.2.2.2"), RUSubnet: "10.0.0.1/24; reboot"}, "подсеть указана неверно"},
		{"выход совпадает с RU", JobInput{RU: srv("1.1.1.1"), EU: srv("2.2.2.2"), EX: srv("1.1.1.1")}, "тот же адрес"},
		{"подсеть выхода пересекается", JobInput{RU: srv("1.1.1.1"), EU: srv("2.2.2.2"), EX: srv("3.3.3.3"), EXSubnet: "172.16.17.5/24"}, "подсеть сервера-выхода пересекается"},
		{"три сервера", JobInput{RU: srv("1.1.1.1"), EU: srv("2.2.2.2"), EX: srv("3.3.3.3")}, ""},
		{"плохое имя клиента", JobInput{RU: srv("1.1.1.1"), EU: srv("2.2.2.2"), ExtraClients: "anna, ivan.petrov"}, "имя клиента"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := c.in
			err := in.validate()
			if c.err == "" {
				if err != nil {
					t.Fatalf("неожиданная ошибка: %v", err)
				}
				if in.Protocol != "3.1" || in.RUSubnet == "" || in.EUSubnet == "" || in.RU.Port != 22 {
					t.Fatalf("не заполнены значения по умолчанию: %+v", in)
				}
				if in.threeHop() != (c.in.EX.Host != "") || (in.threeHop() && in.EXSubnet == "") {
					t.Fatalf("неверная настройка третьего сервера: %+v", in)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Fatalf("ждали ошибку с %q, получили %v", c.err, err)
			}
		})
	}
}

func TestVersionLess(t *testing.T) {
	for _, c := range []struct {
		a, b string
		less bool
	}{
		{"1.9.0", "1.10.0", true}, {"1.17.0", "1.17.1", true}, {"1.17", "1.17.0", false},
		{"2.0.0", "1.99.9", false}, {"1.17.1", "1.17.1", false},
	} {
		if got := versionLess(c.a, c.b); got != c.less {
			t.Errorf("versionLess(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

// Ключ сервера запоминается между «запусками» (новыми Remote) и подмена замечается.
func TestHostKeyRemembered(t *testing.T) {
	t.Setenv("AWGC_DATA", t.TempDir())
	key := func() ssh.PublicKey {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		k, _ := ssh.NewPublicKey(pub)
		return k
	}
	k1, k2 := key(), key()
	check := func(k ssh.PublicKey) error {
		r := NewRemote(ServerCfg{Host: "203.0.113.5", Port: 22, Password: "x"}, func(string) {})
		cfg, err := r.sshConfig()
		if err != nil {
			t.Fatal(err)
		}
		return cfg.HostKeyCallback("", nil, k)
	}
	if err := check(k1); err != nil {
		t.Fatalf("первое подключение: %v", err)
	}
	if err := check(k1); err != nil {
		t.Fatalf("тот же ключ после «перезапуска»: %v", err)
	}
	err := check(k2)
	if err == nil || !isFatalSSH(humanSSHError(err)) || !strings.Contains(err.Error(), "[[HOSTKEY 203.0.113.5:22]]") {
		t.Fatalf("подмена ключа не замечена: %v", err)
	}
	if err := setHostKey("203.0.113.5:22", ""); err != nil { // «Доверять новому ключу»
		t.Fatal(err)
	}
	if err := check(k2); err != nil {
		t.Fatalf("новый ключ после подтверждения: %v", err)
	}
	if clean("ошибка [[HOSTKEY 1.2.3.4:22]]") != "ошибка" {
		t.Fatal("метка HOSTKEY попадает в журнал")
	}
}

// Пока запрос к API выполняется, программа не должна закрываться сама.
func TestIdleWaitsForRequests(t *testing.T) {
	token, session = "t", "s"
	h := &Hub{subs: map[chan []byte]struct{}{}, lastSub: time.Now().Add(-time.Hour)}
	old := hub
	hub = h
	defer func() { hub = old }()
	inside := make(chan bool, 1)
	srv := httptest.NewServer(api(func(w http.ResponseWriter, r *http.Request) { inside <- hub.Idle(time.Second) }))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodPost, srv.URL, nil)
	req.Header.Set("X-Token", "t")
	req.AddCookie(&http.Cookie{Name: cookieName(), Value: session})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if <-inside {
		t.Fatal("во время запроса программа считает себя простаивающей")
	}
	if !hub.Idle(time.Second) {
		t.Fatal("после запроса программа должна считать себя простаивающей")
	}
}

func TestPapi(t *testing.T) {
	t.Setenv("AWGC_DATA", t.TempDir())
	token, session = "t", "s"
	p, err := saveProfile(Profile{Name: "Тест", RU: ServerCfg{Host: "1.1.1.1", Password: "x"}, EU: ServerCfg{Host: "2.2.2.2", Password: "y"}})
	if err != nil {
		t.Fatal(err)
	}
	h := papi(func(m *mctx, r toolReq) (any, error) {
		return map[string]any{"name": m.p.Name, "port": r.Port}, nil
	})
	do := func(body string) string {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		req.Header.Set("X-Token", "t")
		req.AddCookie(&http.Cookie{Name: cookieName(), Value: "s"})
		h(w, req)
		return strings.TrimSpace(w.Body.String())
	}
	if got := do(`{"id":"` + p.ID + `","port":443}`); got != `{"name":"Тест","port":443}` {
		t.Fatalf("ответ: %s", got)
	}
	if got := do(`{"id":"nope"}`); !strings.Contains(got, "профиль не найден") {
		t.Fatalf("чужой профиль: %s", got)
	}
	if got := do(`{`); !strings.Contains(got, "неверный запрос") {
		t.Fatalf("испорченный запрос: %s", got)
	}
}

// После смены порта на EU/транзите сервер RU обязан перезапустить awg-routing,
// иначе маршрут в таблицу 100 пропадает и защита блокирует зарубежный трафик.
func TestPortPeer(t *testing.T) {
	if peer, _, _, restart := portPeer("EU"); peer != "RU" || !strings.Contains(restart, "restart awg-routing") {
		t.Fatalf("EU: peer=%s restart=%q", peer, restart)
	}
	if peer, _, extra, _ := portPeer("EX"); peer != "EU" || extra != "/root/mid_host.conf" {
		t.Fatalf("EX: peer=%s extra=%s", peer, extra)
	}
	if peer, _, _, _ := portPeer("RU"); peer != "" {
		t.Fatalf("RU: peer=%s", peer)
	}
}

// Страница с токеном открывается только с ключом запуска (он лежит в папке
// пользователя), другая учётная запись Windows токен не получит.
func TestIndexNeedsLaunchKey(t *testing.T) {
	token, launchKey, session = "tok123", "key456", "sess789"
	get := func(url string, c *http.Cookie) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, url, nil)
		if c != nil {
			req.AddCookie(c)
		}
		handleIndex(w, req)
		return w
	}
	if w := get("/", nil); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "tok123") {
		t.Fatalf("без ключа: %d", w.Code)
	}
	if w := get("/?k=wrong", nil); w.Code != http.StatusForbidden || len(w.Result().Cookies()) != 0 {
		t.Fatalf("неверный ключ: %d", w.Code)
	}
	w := get("/?k=key456", nil)
	cs := w.Result().Cookies()
	if w.Code != http.StatusSeeOther || len(cs) != 1 || cs[0].Value != "sess789" || !cs[0].HttpOnly || cs[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("верный ключ: %d %+v", w.Code, cs)
	}
	if w := get("/", cs[0]); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "tok123") {
		t.Fatalf("с cookie: %d", w.Code)
	}
	// API без cookie не работает даже с верным токеном
	rw := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/state", nil)
	req.Header.Set("X-Token", "tok123")
	api(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })(rw, req)
	if rw.Code != http.StatusForbidden {
		t.Fatalf("API без cookie: %d", rw.Code)
	}
}

// S4 = 16 — признак WireGuard, только если нет ContentPaddingAddition (профиль 3.1 его маскирует).
func TestS4Warn(t *testing.T) {
	for _, c := range []struct {
		s4, cpa string
		warn    bool
	}{{"16", "0", true}, {"16", "1", false}, {"17", "0", false}, {"", "", false}} {
		if _, w := s4Of(map[string]string{"S4": c.s4, "CPA": c.cpa}); w != c.warn {
			t.Errorf("S4=%s CPA=%s: %v", c.s4, c.cpa, w)
		}
	}
}

// Список российских сетей: комментарии допустимы (ipverse), сеть шире /8 — список отвергается.
func TestRUZoneFetch(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("нет curl")
	}
	s := string(cascadeScript)
	a := strings.Index(s, "fetch_ru_zone() {")
	b := strings.Index(s[a:], "\n}\n")
	fn := s[a : a+b+3]
	d := t.TempDir()
	var good strings.Builder
	good.WriteString("# Country: Russia (RU)\n#\n")
	for i := 0; i < 1200; i++ {
		fmt.Fprintf(&good, "10.%d.%d.0/24\n", i/250, i%250)
	}
	write := func(n, c string) string {
		p := filepath.Join(d, n)
		_ = os.WriteFile(p, []byte(c), 0o644)
		return "file://" + p
	}
	run := func(url string) error {
		cmd := exec.Command("bash", "-c", fn+"\nfetch_ru_zone \"$1\"", "x", url)
		cmd.Env = append(os.Environ(), "RU_ZONE="+filepath.Join(d, "z"))
		return cmd.Run()
	}
	if err := run(write("good.txt", good.String())); err != nil {
		t.Fatalf("список с комментариями отвергнут: %v", err)
	}
	if err := run(write("bad.txt", good.String()+"0.0.0.0/1\n")); err == nil {
		t.Fatal("список с сетью 0.0.0.0/1 принят")
	}
	if err := run(write("oct.txt", good.String()+"300.1.1.0/24\n")); err == nil {
		t.Fatal("список с октетом больше 255 принят")
	}
}

// Срок: установщик с 6.4.0 отвергает ведущий ноль (07d) и ноль.
func TestExpiresRe(t *testing.T) {
	for s, ok := range map[string]bool{"1d": true, "30d": true, "12h": true, "4w": true, "9999d": true,
		"07d": false, "0d": false, "30": false, "30m": false, "10000d": false, "": false, "1d;reboot": false} {
		if expiresRe.MatchString(s) != ok {
			t.Errorf("expiresRe(%q) = %v", s, !ok)
		}
	}
}

func TestParseGuard(t *testing.T) {
	r := parseGuard("RU", "@@NOW 100\n@@F24 2\n@@F7 3\n@@U7 2\n@@IP 2 1.2.3.4\n@@IP 1 5.6.7.8\n@@OK 50 root 7.7.7.7 password\n@@OK 60 root 7.7.7.7 publickey\n@@PA no\n@@PRL without-password\n@@DROPIN 1\n@@F2B active\n@@BANNED 4\n@@B24 9\n@@PORT 5 tcp/3389\n")
	if r.F24 != 2 || r.F7 != 3 || len(r.IPs) != 2 || r.IPs[0].IP != "1.2.3.4" || r.Password || !r.DropIn || r.F2B != "active" || r.Banned != 4 || r.B24 != 9 || len(r.Ports) != 1 {
		t.Fatalf("parseGuard: %+v", r)
	}
	if len(r.Logins) != 2 || r.Logins[0].Method != "publickey" {
		t.Fatalf("входы не по убыванию времени: %+v", r.Logins)
	}
	if parseGuard("EU", "@@PA yes\n").F2B != "none" || !parseGuard("EU", "@@PA yes\n").Password {
		t.Fatal("значения по умолчанию")
	}
}

// Ключ, созданный программой, читается обратно и годится для входа по SSH.
func TestNewSSHKey(t *testing.T) {
	k, err := newSSHKey("amneziawg-cascade test")
	if err != nil || !strings.Contains(k, "OPENSSH PRIVATE KEY") {
		t.Fatalf("newSSHKey: %v", err)
	}
	s, err := parseKey(k, "")
	if err != nil || s.PublicKey().Type() != "ssh-ed25519" {
		t.Fatalf("parseKey: %v", err)
	}
}

// Новый пароль без ключа не стирает ключ (на сервере может быть вход только по ключу).
func TestKeepSecrets(t *testing.T) {
	old := ServerCfg{Host: "1.1.1.1", Password: "p", Key: "K"}
	n := ServerCfg{Host: "1.1.1.1", Password: "p2"}
	keepSecrets(&n, old)
	if n.Key != "K" || n.Password != "p2" {
		t.Fatalf("ключ потерян: %+v", n)
	}
	n = ServerCfg{Host: "2.2.2.2", Password: "p2"}
	keepSecrets(&n, old)
	if n.Key != "" {
		t.Fatal("ключ от старого адреса перенесён на новый сервер")
	}
	n = ServerCfg{Host: "1.1.1.1"}
	keepSecrets(&n, old)
	if n.Key != "K" || n.Password != "p" {
		t.Fatalf("пустые поля: %+v", n)
	}
}

// Блокировщик рекламы: исключение убирает домен и его поддомены из списка,
// а поддомен заблокированной зоны отвечает по-обычному через server=/d/#.
func TestAdblockBuild(t *testing.T) {
	s := string(adblockScript)
	fn := func(name string) string {
		a := strings.Index(s, name+"() {")
		b := strings.Index(s[a:], "\n}\n")
		return s[a : a+b+3]
	}
	d := t.TempDir()
	_ = os.WriteFile(filepath.Join(d, "list.conf"), []byte("local=/ads.example.com/\nlocal=/x.ads.example.com/\nlocal=/tracker.net/\nlocal=/keep.org/\n"), 0o644)
	_ = os.WriteFile(filepath.Join(d, "allow"), []byte("Ads.Example.com\n# комментарий\n*.mail.tracker.net\nне домен\n"), 0o644)
	script := fn("level") + fn("build") + "\nbuild"
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append(os.Environ(), "D="+d, "ALLOW="+filepath.Join(d, "allow"), "LEVELF="+filepath.Join(d, "lvl"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	b, _ := os.ReadFile(filepath.Join(d, "block.conf"))
	got := string(b)
	for _, w := range []string{"local=/tracker.net/", "local=/keep.org/", "server=/ads.example.com/#", "server=/mail.tracker.net/#"} {
		if !strings.Contains(got, w+"\n") {
			t.Errorf("нет %q в\n%s", w, got)
		}
	}
	if strings.Contains(got, "local=/ads.example.com/") || strings.Contains(got, "local=/x.ads.example.com/") {
		t.Errorf("исключение осталось заблокированным:\n%s", got)
	}
}

func TestParseAllow(t *testing.T) {
	l, err := parseAllow("https://Ads.Example.com/path\n*.foo.ru, bar.org;bar.org\n\n")
	if err != nil || strings.Join(l, " ") != "ads.example.com foo.ru bar.org" {
		t.Fatalf("parseAllow: %v %v", l, err)
	}
	if _, err := parseAllow("rm -rf"); err == nil {
		t.Fatal("мусор принят")
	}
	if _, err := parseAllow("$(reboot).ru"); err == nil {
		t.Fatal("подстановка принята")
	}
}
