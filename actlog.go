// Copyright (c) 2026 AACH
// SPDX-License-Identifier: MIT

package main

// Журнал действий: всё, что пользователь делает в программе (кроме простого
// просмотра), пишется в log.txt рядом с журналом установки — с датой, профилем,
// параметрами и результатом. Пароли, ключи и содержимое файлов не пишутся.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Какие запросы — действия и как они называются в журнале. Просмотр (состояние,
// список пользователей, статистика, опрос задач) сюда не входит — иначе журнал
// за день вырос бы до мегабайтов; ход задач пишется отдельно (logTaskChunk).
var actionNames = map[string]string{
	"/api/profile-save":       "Сохранение профиля",
	"/api/profile-delete":     "Удаление профиля",
	"/api/m/client":           "Просмотр ключа и QR-кода",
	"/api/m/add":              "Добавление пользователя",
	"/api/m/remove":           "Удаление пользователя",
	"/api/m/rename":           "Переименование пользователя",
	"/api/m/reissue":          "Перевыпуск ключа",
	"/api/m/expiry":           "Изменение срока пользователя",
	"/api/m/guard-keyonly":    "Вход по SSH только по ключу",
	"/api/m/guard-f2b":        "fail2ban",
	"/api/m/guard-key-export": "Сохранение SSH-ключа",
	"/api/m/restart-vpn":      "Перезапуск VPN",
	"/api/m/reboot":           "Перезагрузка сервера RU",
	"/api/m/server-reboot":    "Перезагрузка сервера",
	"/api/m/backup":           "Резервная копия",
	"/api/m/restore":          "Восстановление из копии",
	"/api/m/routing-update":   "Обновление маршрутизации",
	"/api/m/task-start":       "Запуск задачи",
	"/api/m/excl-set":         "«Мимо VPN»: применение списка",
	"/api/m/eu-set":           "«Через EU»: применение списка",
	"/api/m/check-site":       "Проверка сайта с сервера RU",
	"/api/m/ip-change":        "Смена IP-адреса сервера",
	"/api/m/dns-set":          "«Домены РФ»",
	"/api/cancel":             "Остановка установки",
	"/api/ipcheck":            "Проверка адресов серверов",
	"/api/m/agent-set":        "Агент и Telegram: включение / сохранение",
	"/api/m/agent-off":        "Агент и Telegram: выключение",
	"/api/m/agent-test":       "Агент и Telegram: тестовое сообщение",
	"/api/m/agent-backup":     "Агент и Telegram: резервная копия сейчас",
	"/api/m/limits-set":       "Лимиты трафика: сохранение",
	"/api/m/exits-remove":     "Выходы: удаление резервного выхода",
	"/api/m/exits-warp":       "Выходы: WARP",
	"/api/m/eu-auto":          "«Через EU»: автосписок заблокированного",
	"/api/m/mtproto-set":      "MTProto-прокси: включение / выключение",
	"/api/m/adblock-set":      "Блокировка рекламы: включение / выключение / исключения",
	"/api/m/exitip-set":       "Второй IP для выхода",
	"/api/m/regen-files":      "Обновление файлов подключения",
	"/api/m/port-set":         "Смена порта AmneziaWG",
	"/api/m/sec-fix":          "Исправления безопасности",
	"/api/m/scripts-update":   "Обновление скриптов AmneziaWG",
	"/api/m/kmod-update":      "Обновление модуля ядра AmneziaWG",
	"/api/m/awg-update":       "Обновление AmneziaWG",
}

var taskNames = map[string]string{"update": "обновление пакетов", "uninstall": "удаление VPN"}

// actReq — безопасные поля запроса, которые можно писать в журнал.
type actReq struct {
	ID      string          `json:"id"`
	Name    string          `json:"name"`
	NewName string          `json:"newName"`
	Expires string          `json:"expires"`
	Backup  string          `json:"backup"`
	Target  string          `json:"target"`
	Task    string          `json:"task"`
	Reboot  bool            `json:"reboot"`
	NewHost string          `json:"newHost"`
	Force   bool            `json:"force"`
	Host    string          `json:"host"`
	Nets    string          `json:"nets"`
	Action  string          `json:"action"`
	TLDs    bool            `json:"tlds"`
	Custom  string          `json:"custom"`
	RU      json.RawMessage `json:"ru"`
	EU      json.RawMessage `json:"eu"`
	EX      json.RawMessage `json:"ex"`
}

// hostOf: поле ru/eu — строка (проверка адресов) или объект с host (профиль).
func hostOf(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var o struct {
		Host string `json:"host"`
	}
	_ = json.Unmarshal(raw, &o)
	return o.Host
}

func (a *actReq) describe(path string) string {
	var d []string
	add := func(k, v string) {
		if v != "" {
			d = append(d, k+" "+v)
		}
	}
	switch path {
	case "/api/profile-save":
		add("название", "«"+a.Name+"»")
		add("RU", hostOf(a.RU))
		add("EU", hostOf(a.EU))
		add("выход", hostOf(a.EX))
	case "/api/ipcheck":
		add("RU", hostOf(a.RU))
		add("EU", hostOf(a.EU))
		add("выход", hostOf(a.EX))
	case "/api/m/rename":
		add("", a.Name+" → "+a.NewName)
	case "/api/m/add":
		add("", a.Name)
		add("срок", a.Expires)
	case "/api/m/expiry":
		add("", a.Name)
		add(a.Action, a.Expires)
	case "/api/m/task-start":
		t := taskNames[a.Task]
		if t == "" {
			t = a.Task
		}
		add("", t+" на сервере "+strings.ToUpper(a.Target))
		if a.Task == "update" && a.Reboot {
			d = append(d, "с перезагрузкой при необходимости")
		}
	case "/api/m/restore":
		add("копия", a.Backup)
		add("что", a.Target)
	case "/api/m/excl-set", "/api/m/eu-set":
		n := len(strings.Fields(strings.NewReplacer(",", " ", ";", " ").Replace(a.Nets)))
		d = append(d, fmt.Sprintf("сетей: %d", n))
	case "/api/m/ip-change":
		add("сервер", strings.ToUpper(a.Target))
		add("новый адрес", a.NewHost)
		if a.Force {
			d = append(d, "принудительно")
		}
	case "/api/m/dns-set":
		act := map[string]string{"enable": "включение", "apply": "сохранение настроек", "disable": "выключение"}[a.Action]
		add("", act)
		n := len(strings.Fields(strings.NewReplacer(",", " ", ";", " ").Replace(a.Custom)))
		d = append(d, fmt.Sprintf("своих доменов: %d", n))
		if a.TLDs {
			d = append(d, "зоны .ru/.рф/.su целиком")
		}
	case "/api/m/server-reboot":
		add("", strings.ToUpper(a.Target))
	default:
		add("", a.Name)
		add("", a.Host)
	}
	return strings.TrimSpace(strings.Join(d, ", "))
}

// capWriter запоминает начало ответа, чтобы понять, чем закончилось действие.
type capWriter struct {
	http.ResponseWriter
	buf bytes.Buffer
}

func (c *capWriter) Write(b []byte) (int, error) {
	if room := 8192 - c.buf.Len(); room > 0 {
		if len(b) < room {
			room = len(b)
		}
		c.buf.Write(b[:room])
	}
	return c.ResponseWriter.Write(b)
}

func (c *capWriter) Flush() {
	if f, ok := c.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// actionLog — прослойка перед обработчиками: пишет действия в журнал.
func actionLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		title, ok := actionNames[r.URL.Path]
		if !ok || r.Method != http.MethodPost || !eq(r.Header.Get("X-Token"), token) || !hasSession(r) {
			next.ServeHTTP(w, r)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 2<<20))
		r.Body = io.NopCloser(bytes.NewReader(body))
		var a actReq
		_ = json.Unmarshal(body, &a)
		who := ""
		if a.ID != "" {
			if p, err := getProfile(a.ID); err == nil {
				who = "«" + p.Name + "»: "
			}
		}
		cw := &capWriter{ResponseWriter: w}
		t0 := time.Now()
		next.ServeHTTP(cw, r)
		res := "OK"
		var out struct {
			Error     string `json:"error"`
			NeedForce bool   `json:"needForce"`
			Reason    string `json:"reason"`
		}
		if json.Unmarshal(cw.buf.Bytes(), &out) == nil || cw.buf.Len() >= 8192 {
			switch {
			case out.Error != "":
				res = "ОШИБКА: " + hkMarkRe.ReplaceAllString(out.Error, "")
			case out.NeedForce:
				res = "НЕ ВЫПОЛНЕНО: " + out.Reason
			}
		}
		desc := a.describe(r.URL.Path)
		if desc != "" {
			desc = " (" + desc + ")"
		}
		logLine(fmt.Sprintf("[Действие] %s%s%s — %s [%.1f с]", who, title, desc, res, time.Since(t0).Seconds()))
	})
}

// logTaskChunk пишет в журнал вывод задачи на сервере (обновление, удаление).
func logTaskChunk(role, task, chunk string) {
	name := taskNames[task]
	if name == "" {
		name = task
	}
	for _, l := range strings.Split(chunk, "\n") {
		if l = strings.TrimRight(l, " \t\r"); strings.TrimSpace(l) != "" {
			logLine(fmt.Sprintf("[%s] [%s] %s", role, name, l))
		}
	}
}

// Изменения состояния каскада (появились или ушли проблемы) — без повтора
// каждые 30 секунд одного и того же.
var (
	stateMu   sync.Mutex
	lastState = map[string]string{}
)

func logStateChange(p *Profile, problems []string) {
	s := strings.Join(problems, "; ")
	stateMu.Lock()
	prev, seen := lastState[p.ID]
	lastState[p.ID] = s
	stateMu.Unlock()
	if seen && prev == s || !seen && s == "" {
		return
	}
	if s == "" {
		logLine(fmt.Sprintf("[Состояние] «%s»: проблем нет, каскад работает", p.Name))
	} else {
		logLine(fmt.Sprintf("[Состояние] «%s»: %s", p.Name, s))
	}
}

func logPath() string {
	home, _ := os.UserHomeDir()
	dir := filepath.Join(home, "Documents", "AmneziaWG-Cascade")
	if st, err := os.Stat(filepath.Join(home, "Documents")); err != nil || !st.IsDir() {
		dir = filepath.Join(home, "AmneziaWG-Cascade")
	}
	return filepath.Join(dir, "log.txt")
}

// rotateLog: журнал больше 5 МБ переименовывается в log.old.txt (прежний старый удаляется).
func rotateLog(path string) {
	if st, err := os.Stat(path); err == nil && st.Size() > 5<<20 {
		old := strings.TrimSuffix(path, ".txt") + ".old.txt"
		_ = os.Remove(old)
		_ = os.Rename(path, old)
	}
}

func handleOpenLog(w http.ResponseWriter, r *http.Request) {
	p := logPath()
	if _, err := os.Stat(p); err != nil {
		writeJSON(w, map[string]string{"error": "журнал ещё пуст"})
		return
	}
	openLogFile(p)
	writeJSON(w, map[string]any{"ok": true})
}

var (
	finMu   sync.Mutex
	lastFin = map[string]time.Time{}
)

// logTaskFinish — итог задачи; один раз, даже если окно опросило её повторно.
func logTaskFinish(p *Profile, role, task string, rc int) {
	key := p.ID + "/" + role + "/" + task
	finMu.Lock()
	if t, ok := lastFin[key]; ok && time.Since(t) < 10*time.Minute {
		finMu.Unlock()
		return
	}
	lastFin[key] = time.Now()
	finMu.Unlock()
	name := taskNames[task]
	if name == "" {
		name = task
	}
	res := "успешно"
	if rc != 0 {
		res = fmt.Sprintf("с ошибкой (код %d)", rc)
	}
	logLine(fmt.Sprintf("[%s] [%s] «%s»: задача завершена %s", role, name, p.Name, res))
}
