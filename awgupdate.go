// Copyright (c) 2026 AACH
// SPDX-License-Identifier: MIT

package main

// Обновление AmneziaWG на уже работающих серверах без переустановки:
//   - скрипты управления (manage_amneziawg.sh и awg_common.sh) — установщик кладёт
//     их один раз и сам больше не обновляет. Программа скачивает пару из последнего
//     релиза на компьютер, проверяет подпись minisign автора установщика и только
//     потом кладёт на сервер (как блок «Как обновить скрипты» в ADVANCED.md);
//   - модуль ядра с исправлением ошибки I1–I5 (amneziawg-linux-kernel-module#233):
//     на пути PPA — apt-get install --only-upgrade amneziawg-dkms и перезагрузка;
//     для линии 2.0 и модуля из закреплённого исходника — только подсказка
//     (лечится повторным запуском установщика с --force, его не автоматизируем).

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/blake2b"
)

const (
	installerReleases = "https://github.com/bivlked/amneziawg-installer/releases"
	// Открытый ключ minisign автора установщика (README.md#proverka-podpisi, id 3E598A1C01907E17).
	installerPubKey = "RWQXfpABHIpZPttqrwYrQNHRTk/iLIz4cVh9KkRwAElHP+CoW/NPEysN"
	manageRemote    = "/root/awg/manage_amneziawg.sh"
	commonRemote    = "/root/awg/awg_common.sh"
)

// ---------- minisign ----------

// verifyMinisign проверяет подпись minisign (.minisig) файла и возвращает
// проверенный «trusted comment».
func verifyMinisign(pubB64 string, msg, sigFile []byte) (string, error) {
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pubB64))
	if err != nil || len(pub) != 42 || string(pub[:2]) != "Ed" {
		return "", errors.New("неверный открытый ключ подписи")
	}
	lines := strings.Split(strings.ReplaceAll(string(sigFile), "\r", ""), "\n")
	if len(lines) < 4 || !strings.HasPrefix(lines[2], "trusted comment: ") {
		return "", errors.New("файл подписи повреждён")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[1]))
	if err != nil || len(sig) != 74 {
		return "", errors.New("файл подписи повреждён")
	}
	if string(sig[2:10]) != string(pub[2:10]) {
		return "", errors.New("файл подписан другим ключом")
	}
	key := ed25519.PublicKey(pub[10:42])
	data := msg
	switch string(sig[:2]) {
	case "ED": // подписан хеш BLAKE2b-512 файла
		h := blake2b.Sum512(msg)
		data = h[:]
	case "Ed":
	default:
		return "", errors.New("неизвестный алгоритм подписи")
	}
	if !ed25519.Verify(key, data, sig[10:74]) {
		return "", errors.New("подпись не сходится")
	}
	trusted := strings.TrimPrefix(lines[2], "trusted comment: ")
	global, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[3]))
	if err != nil || len(global) != 64 {
		return "", errors.New("файл подписи повреждён")
	}
	if !ed25519.Verify(key, append(append([]byte{}, sig[10:74]...), trusted...), global) {
		return "", errors.New("подпись комментария не сходится")
	}
	return trusted, nil
}

// trustedTag — версия релиза из проверенного комментария
// «amneziawg-installer v6.3.12 manage_amneziawg.sh» (имя файла обязано совпасть).
func trustedTag(trusted, file string) string {
	re := regexp.MustCompile(`^amneziawg-installer v([0-9]+(?:\.[0-9]+)*) ` + regexp.QuoteMeta(file) + `$`)
	if m := re.FindStringSubmatch(strings.TrimSpace(trusted)); m != nil {
		return m[1]
	}
	return ""
}

// cmpVer сравнивает версии вида 6.3.12: -1, 0, 1.
func cmpVer(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

var verRe = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}$`)

// ---------- последний релиз ----------

var (
	relMu     sync.Mutex
	relTag    string
	relTagAt  time.Time
	pairCache = map[string]*scriptPair{}
)

type scriptPair struct {
	tag            string
	manage, common []byte
	at             time.Time
}

// latestInstallerTag — номер последнего релиза установщика (по перенаправлению
// releases/latest → releases/tag/vX.Y.Z), для показа. Ставится всегда проверенная пара.
func latestInstallerTag() string {
	relMu.Lock()
	defer relMu.Unlock()
	if relTag != "" && time.Since(relTagAt) < 30*time.Minute {
		return relTag
	}
	c := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Head(installerReleases + "/latest")
	if err != nil {
		return relTag
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if i := strings.LastIndex(loc, "/tag/v"); i >= 0 && verRe.MatchString(loc[i+6:]) {
		relTag, relTagAt = loc[i+6:], time.Now()
	}
	return relTag
}

// signedScripts — проверенная пара скриптов из последнего релиза (en — английская версия).
func signedScripts(en bool) (*scriptPair, error) {
	sfx := ""
	if en {
		sfx = "_en"
	}
	relMu.Lock()
	if p := pairCache[sfx]; p != nil && time.Since(p.at) < 15*time.Minute {
		relMu.Unlock()
		return p, nil
	}
	relMu.Unlock()
	p := &scriptPair{at: time.Now()}
	for _, f := range []string{"manage_amneziawg" + sfx + ".sh", "awg_common" + sfx + ".sh"} {
		body, err := httpGet(installerReleases + "/latest/download/" + f)
		if err != nil {
			return nil, fmt.Errorf("не скачался %s: %v", f, err)
		}
		sig, err := httpGet(installerReleases + "/latest/download/" + f + ".minisig")
		if err != nil {
			return nil, fmt.Errorf("не скачалась подпись %s: %v", f, err)
		}
		trusted, err := verifyMinisign(installerPubKey, body, sig)
		if err != nil {
			return nil, fmt.Errorf("%s не прошёл проверку подписи: %v — файлы на сервер не отправлены", f, err)
		}
		tag := trustedTag(trusted, f)
		if tag == "" {
			return nil, fmt.Errorf("%s: подпись не от релиза установщика — файлы на сервер не отправлены", f)
		}
		if p.tag != "" && p.tag != tag {
			return nil, fmt.Errorf("скрипты из разных релизов (%s и %s) — попробуйте позже", p.tag, tag)
		}
		p.tag = tag
		if strings.HasPrefix(f, "manage") {
			p.manage = body
		} else {
			p.common = body
		}
	}
	relMu.Lock()
	pairCache[sfx] = p
	if relTag == "" || cmpVer(p.tag, relTag) > 0 {
		relTag, relTagAt = p.tag, time.Now()
	}
	relMu.Unlock()
	return p, nil
}

// ---------- состояние сервера ----------

// awgCheckCmd — версия скриптов, язык, модуль ядра и пакет DKMS.
const awgCheckCmd = `M=` + manageRemote + `
echo "@@MGRF $([ -f $M ] && echo 1)"
echo "@@MGR $(sed -n 's/^SCRIPT_VERSION="\(.*\)"/\1/p' $M 2>/dev/null | head -1)"
echo "@@MGRCYR $(LC_ALL=C grep -c "$(printf '\320')" $M 2>/dev/null)"
echo "@@KL $(cat /sys/module/amneziawg/version 2>/dev/null)"
echo "@@KD $(find /lib/modules/$(uname -r) -name 'amneziawg.ko*' 2>/dev/null | while read -r f; do modinfo -F version "$f" 2>/dev/null; done | sort -u | tr '\n' ' ')"
echo "@@DKMS $(dpkg-query -W -f='${Status}|${Version}' amneziawg-dkms 2>/dev/null)"
echo "@@HOLD $(apt-mark showhold 2>/dev/null | grep -x amneziawg-dkms)"
`

var kmodRe = regexp.MustCompile(`^([0-9]+)\.([0-9]+)\.([0-9]{8})(-([0-9]{1,4}))?([^0-9]|$)`)

// kmodHas233Fix — то же правило, что _awg_kmod_has_233_fix в awg_common.sh:
// исправление есть в линии 3.1 начиная с 3.1.20261113-02.
func kmodHas233Fix(v string) bool {
	m := kmodRe.FindStringSubmatch(v)
	if m == nil {
		return false
	}
	maj, _ := strconv.Atoi(m[1])
	mnr, _ := strconv.Atoi(m[2])
	day, _ := strconv.Atoi(m[3])
	if !(maj > 3 || (maj == 3 && mnr >= 1)) {
		return false
	}
	if day > 20261113 {
		return true
	}
	suf, _ := strconv.Atoi(m[5])
	return day == 20261113 && m[5] != "" && suf >= 2
}

func kmodLine3(v string) bool {
	m := kmodRe.FindStringSubmatch(v)
	if m == nil {
		return false
	}
	maj, _ := strconv.Atoi(m[1])
	mnr, _ := strconv.Atoi(m[2])
	return maj > 3 || (maj == 3 && mnr >= 1)
}

type awgState struct {
	Manage   string `json:"manage"`             // установленная версия скриптов; "" — не определена
	NoManage bool   `json:"noManage,omitempty"` // скриптов управления на сервере нет
	En       bool   `json:"-"`
	Kmod     string `json:"kmod"`      // версия модуля (загруженного, иначе файла)
	KmodNew  string `json:"kmodNew"`   // версия файла, если отличается от загруженного
	KState   string `json:"kmodState"` // ok | reboot | apt | force | unknown | none
}

func parseAWGState(kv map[string]string) awgState {
	s := awgState{Manage: kv["MGR"]}
	if !verRe.MatchString(s.Manage) {
		s.Manage = ""
	}
	s.NoManage = kv["MGRF"] != "1"
	n, _ := strconv.Atoi(kv["MGRCYR"])
	s.En = !s.NoManage && n < 100
	loaded := strings.TrimSpace(kv["KL"])
	disk := strings.Fields(kv["KD"])
	dkms := strings.HasPrefix(kv["DKMS"], "install ok installed")
	held := kv["HOLD"] == "amneziawg-dkms"
	allFixed := len(disk) > 0
	for _, d := range disk {
		allFixed = allFixed && kmodHas233Fix(d)
	}
	s.Kmod = loaded
	if loaded == "" && len(disk) > 0 {
		s.Kmod = strings.Join(disk, ", ")
	}
	if loaded != "" && len(disk) > 0 && (len(disk) > 1 || disk[0] != loaded) {
		s.KmodNew = strings.Join(disk, ", ")
	}
	cur := loaded
	if cur == "" && len(disk) > 0 {
		cur = disk[0]
	}
	switch {
	case loaded == "" && len(disk) == 0:
		s.KState = "none"
	case loaded != "" && kmodHas233Fix(loaded), loaded == "" && allFixed:
		s.KState = "ok"
	case loaded != "" && allFixed:
		s.KState = "reboot" // новый модуль уже на диске, в ядре — прежний
	case kmodRe.FindStringSubmatch(cur) == nil:
		s.KState = "unknown"
	case dkms && !held && kmodLine3(cur):
		s.KState = "apt"
	default:
		s.KState = "force"
	}
	return s
}

func awgStateOf(c *conn) (awgState, error) {
	out, _, _, err := c.lockedRun(awgCheckCmd, nil, 40*time.Second)
	if err != nil {
		return awgState{}, err
	}
	return parseAWGState(kvLines(out)), nil
}

// ---------- обновление скриптов ----------

// updateScripts кладёт на сервер проверенную пару скриптов из последнего релиза.
// Возвращает установленную версию и признак «уже последняя».
func updateScripts(c *conn, st awgState) (string, bool, error) {
	if st.NoManage {
		return "", false, errors.New("на сервере нет скриптов управления AmneziaWG (" + manageRemote + ")")
	}
	if st.Manage == "" {
		return "", false, errors.New("версия скриптов на сервере не определяется (установка старше 5.7.0) — такой сервер обновляется только повторной установкой с --force")
	}
	p, err := signedScripts(st.En)
	if err != nil {
		return "", false, err
	}
	switch cmpVer(p.tag, st.Manage) {
	case -1:
		return "", false, fmt.Errorf("последний релиз %s старше установленного %s — ничего не меняю", p.tag, st.Manage)
	case 0:
		return st.Manage, true, nil
	}
	if err := c.upload(manageRemote+".new", p.manage, "700"); err != nil {
		return "", false, err
	}
	if err := c.upload(commonRemote+".new", p.common, "700"); err != nil {
		return "", false, err
	}
	out, se, code, err := c.lockedRun(`set -u
cd /root/awg || exit 1
M=manage_amneziawg.sh C=awg_common.sh
bash -n $M.new && bash -n $C.new || { rm -f $M.new $C.new; echo "@@ERR синтаксис"; exit 2; }
bash ./$M --json --no-color list >/dev/null 2>&1; OLD=$?
cp -p $M $M.bak && cp -p $C $C.bak || exit 1
mv -f $C.new $C && mv -f $M.new $M || { mv -f $M.bak $M; mv -f $C.bak $C; exit 1; }
# новые скрипты должны работать там, где работали прежние; иначе — откат
if [ $OLD -eq 0 ] && ! bash ./$M --json --no-color list >/dev/null 2>&1; then
  mv -f $M.bak $M; mv -f $C.bak $C; echo "@@ERR проверка"; exit 3
fi
echo "@@MGR $(sed -n 's/^SCRIPT_VERSION="\(.*\)"/\1/p' $M | head -1)"`, nil, 3*time.Minute)
	if err != nil {
		return "", false, err
	}
	switch {
	case code == 2:
		return "", false, errors.New("скачанные скрипты не прошли проверку синтаксиса — прежние оставлены")
	case code == 3:
		return "", false, errors.New("новые скрипты не запустились на сервере — прежние возвращены")
	case code != 0:
		return "", false, fmt.Errorf("скрипты не заменились: %s", tail(se+out, 3))
	}
	v := kvLines(out)["MGR"]
	if v != p.tag {
		return "", false, fmt.Errorf("после замены версия %q вместо %s — проверьте сервер", v, p.tag)
	}
	return v, false, nil
}

// ---------- модуль ядра ----------

const kmodUpgradeCmd = `export DEBIAN_FRONTEND=noninteractive
dpkg-query -W -f='${Status}' amneziawg-dkms 2>/dev/null | grep -q 'install ok installed' || exit 3
apt-mark showhold 2>/dev/null | grep -qx amneziawg-dkms && exit 4
O="-o Acquire::Retries=0 -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"
apt-get -q $O update 2>&1 | tail -2
apt-get -q -y $O install --only-upgrade amneziawg-dkms 2>&1 | tail -8
`

func upgradeKmod(c *conn) (awgState, []string, error) {
	out, se, code, err := c.lockedRun(kmodUpgradeCmd+awgCheckCmd, nil, 20*time.Minute)
	if err != nil {
		return awgState{}, nil, err
	}
	switch code {
	case 3:
		return awgState{}, nil, errors.New("пакет amneziawg-dkms не установлен — модуль собран из закреплённого исходника, обновить его можно только повторной установкой с --force")
	case 4:
		return awgState{}, nil, errors.New("пакет amneziawg-dkms заморожен (apt-mark hold) — модуль собран из закреплённого исходника, обновить его можно только повторной установкой с --force")
	}
	var log []string
	for _, l := range strings.Split(out+se, "\n") {
		if l = strings.TrimSpace(clean(l)); l != "" && !strings.HasPrefix(l, "@@") {
			log = append(log, l)
		}
	}
	return parseAWGState(kvLines(out)), log, nil
}

// ---------- API ----------

func handleScriptsUpdate(m *mctx, r toolReq) (any, error) {
	role, err := roleOf(r.Target)
	if err != nil {
		return nil, err
	}
	c, err := serverConn(m.p, role)
	if err != nil {
		return nil, err
	}
	st, err := awgStateOf(c)
	if err != nil {
		return nil, fmt.Errorf("сервер %s: %v", role, err)
	}
	old := st.Manage
	v, same, err := updateScripts(c, st)
	if err != nil {
		return nil, fmt.Errorf("сервер %s: %v", role, err)
	}
	if !same {
		logLine(fmt.Sprintf("[Обновление] «%s»: сервер %s — скрипты AmneziaWG %s → %s (подпись проверена)", m.p.Name, role, old, v))
	}
	return map[string]any{"ok": true, "old": old, "manage": v, "same": same}, nil
}

func handleKmodUpdate(m *mctx, r toolReq) (any, error) {
	role, err := roleOf(r.Target)
	if err != nil {
		return nil, err
	}
	c, err := serverConn(m.p, role)
	if err != nil {
		return nil, err
	}
	st, log, err := upgradeKmod(c)
	if err != nil {
		return nil, fmt.Errorf("сервер %s: %v", role, err)
	}
	logLine(fmt.Sprintf("[Обновление] «%s»: сервер %s — модуль ядра: %s (новый: %s), %s", m.p.Name, role, st.Kmod, st.KmodNew, st.KState))
	return map[string]any{"ok": st.KState == "ok" || st.KState == "reboot", "state": st, "log": log}, nil
}

// handleAWGUpdate — одной кнопкой (Lite): скрипты, затем модуль, если его можно обновить через apt.
func handleAWGUpdate(m *mctx, r toolReq) (any, error) {
	role, err := roleOf(r.Target)
	if err != nil {
		return nil, err
	}
	c, err := serverConn(m.p, role)
	if err != nil {
		return nil, err
	}
	st, err := awgStateOf(c)
	if err != nil {
		return nil, fmt.Errorf("сервер %s: %v", role, err)
	}
	res := map[string]any{"ok": true, "old": st.Manage}
	if v, same, err := updateScripts(c, st); err != nil {
		res["ok"], res["scriptsError"] = false, err.Error()
	} else {
		res["manage"], res["same"] = v, same
		if !same {
			logLine(fmt.Sprintf("[Обновление] «%s»: сервер %s — скрипты AmneziaWG %s → %s (подпись проверена)", m.p.Name, role, st.Manage, v))
		}
	}
	if st.KState == "apt" {
		ns, _, err := upgradeKmod(c)
		if err != nil {
			res["ok"], res["kmodError"] = false, err.Error()
		} else {
			st.Kmod, st.KmodNew, st.KState = ns.Kmod, ns.KmodNew, ns.KState
			logLine(fmt.Sprintf("[Обновление] «%s»: сервер %s — модуль ядра: %s (новый: %s), %s", m.p.Name, role, st.Kmod, st.KmodNew, st.KState))
		}
	}
	res["kmod"], res["kmodNew"], res["kmodState"] = st.Kmod, st.KmodNew, st.KState
	return res, nil
}

func registerAWGUpdate(mux *http.ServeMux) {
	mux.HandleFunc("/api/m/scripts-update", papi(handleScriptsUpdate))
	mux.HandleFunc("/api/m/kmod-update", papi(handleKmodUpdate))
	mux.HandleFunc("/api/m/awg-update", papi(handleAWGUpdate))
}
