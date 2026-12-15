#!/bin/bash
# Copyright (c) 2026 AACH
# SPDX-License-Identifier: MIT
#
# awgc-guard.sh — вход на сервер по SSH и сканирование портов.
# Боты постоянно перебирают адреса интернета: стучатся в SSH и подбирают
# пароли, пробуют другие порты. Скрипт показывает, сколько таких попыток,
# откуда и куда, и включает защиту: вход по SSH только по ключу и fail2ban.
#
# Команды:
#   stats               — сводка для программы (строки @@…)
#   keyonly-on|off      — вход по SSH только по ключу / снова и по паролю
#   f2b-on ADDR...      — fail2ban для SSH (ADDR — адреса, которые не банить)
#   f2b-off             — выключить fail2ban
set -u
DROPIN=/etc/ssh/sshd_config.d/00-awgc-keyonly.conf
JAIL=/etc/fail2ban/jail.d/awgc.local

die() { echo "ОШИБКА: $*"; exit 1; }

# Сообщения sshd: до OpenSSH 9.8 — «sshd», с 9.8 — «sshd-session».
sshlog() { journalctl -q -o short-unix --no-pager -t sshd -t sshd-session --since "$1" 2>/dev/null; }

sshd_reload() {
    sshd -t 2>&1 || return 1
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || systemctl restart ssh 2>/dev/null || systemctl restart sshd
}

# Действующее значение настройки sshd с учётом всех файлов (sshd -T).
sshd_opt() { sshd -T 2>/dev/null | awk -v k="$1" 'tolower($1)==k {print $2; exit}'; }

case "${1:-}" in
stats)
    now=$(date +%s)
    echo "@@NOW $now"
    echo "@@SINCE $(journalctl -q -o short-unix --no-pager 2>/dev/null | head -1 | cut -d. -f1)"
    # Неудачные подключения: процесс sshd на подключение (pid), в котором был отказ
    # и не было успешного входа. Так одна попытка бота не считается трижды
    # («Invalid user», «Failed password», «Connection closed»).
    sshlog "7 days ago" | awk -v now="$now" '
        { t = int($1); pid = ""; if (match($3, /\[[0-9]+\]/)) pid = substr($3, RSTART + 1, RLENGTH - 2)
          ip = ""; if (match($0, /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/)) ip = substr($0, RSTART, RLENGTH) }
        / Accepted / {
            ok[pid] = 1; n = split($0, f, " ")
            user = ""; meth = ""; for (i = 1; i <= n; i++) { if (f[i] == "Accepted") meth = f[i+1]; if (f[i] == "for" && user == "") user = f[i+1] }
            acc[++na] = t " " user " " ip " " meth; next }
        /Failed |Invalid user|invalid user|authenticating user|maximum authentication|Unable to negotiate|banner exchange|not allowed because|Bad protocol|Did not receive identification/ {
            if (pid != "" && !(pid in seen)) { seen[pid] = 1; pt[pid] = t; pip[pid] = ip } }
        END {
            for (p in seen) { if (p in ok) continue
                if (pt[p] >= now - 86400) f24++; f7++
                if (pip[p] != "") { c[pip[p]]++; if (!(pip[p] in u)) { u[pip[p]] = 1; nu++ } } }
            printf "@@F24 %d\n@@F7 %d\n@@U7 %d\n", f24, f7, nu
            for (ip in c) print "@@IP " c[ip] " " ip | "sort -k2,2nr | head -10"
            close("sort -k2,2nr | head -10")
            for (i = (na > 10 ? na - 9 : 1); i <= na; i++) print "@@OK " acc[i]
        }'
    echo "@@PA $(sshd_opt passwordauthentication)"
    echo "@@PRL $(sshd_opt permitrootlogin)"
    echo "@@SSHPORT $(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | paste -sd, -)"
    echo "@@DROPIN $([ -f "$DROPIN" ] && echo 1)"
    if command -v fail2ban-client >/dev/null 2>&1; then
        echo "@@F2B $(systemctl is-active fail2ban 2>/dev/null)"
        echo "@@BANNED $(fail2ban-client status sshd 2>/dev/null | awk -F: '/Currently banned/ {gsub(/[ \t]/, "", $2); print $2}')"
        echo "@@BANTOTAL $(fail2ban-client status sshd 2>/dev/null | awk -F: '/Total banned/ {gsub(/[ \t]/, "", $2); print $2}')"
    else
        echo "@@F2B none"
    fi
    # Пакеты, которые отбросил UFW (журнал UFW: «[UFW BLOCK] … DPT=порт»).
    echo "@@UFWLOG $(ufw status verbose 2>/dev/null | awk -F': ' '/^Logging/ {print $2}')"
    journalctl -q -k -o short-unix --no-pager --since "7 days ago" 2>/dev/null | grep -F '[UFW BLOCK]' | awk -v now="$now" '
        { t = int($1); p = ""; pr = ""
          if (match($0, / DPT=[0-9]+/)) p = substr($0, RSTART + 5, RLENGTH - 5)
          if (match($0, / PROTO=[A-Z0-9]+/)) pr = substr($0, RSTART + 7, RLENGTH - 7)
          n7++; if (t >= now - 86400) n24++
          if (p != "") c[tolower(pr) "/" p]++
          if (match($0, / SRC=[0-9.]+/)) { s = substr($0, RSTART + 5, RLENGTH - 5); if (!(s in u)) { u[s] = 1; nu++ } } }
        END { printf "@@B24 %d\n@@B7 %d\n@@BU7 %d\n", n24, n7, nu
              for (k in c) print "@@PORT " c[k] " " k | "sort -k2,2nr | head -10" }'
    ;;
keyonly-on)
    [ -d /etc/ssh/sshd_config.d ] || die "в этой системе нет /etc/ssh/sshd_config.d — включите вход только по ключу вручную"
    grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config \
        || die "sshd_config не подключает /etc/ssh/sshd_config.d — включите вход только по ключу вручную"
    # Файл с именем 00-… читается первым, а у sshd действует первое значение настройки:
    # так он главнее, например, 50-cloud-init.conf с PasswordAuthentication yes.
    umask 022
    cat > "$DROPIN" <<'EOF'
# AmneziaWG Cascade: вход по SSH только по ключу (пароли не принимаются).
# Вернуть вход по паролю: удалить этот файл и выполнить systemctl reload ssh.
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
EOF
    if ! sshd_reload; then rm -f "$DROPIN"; sshd_reload; die "sshd не принял настройку — вход по паролю оставлен"; fi
    echo "@@PA $(sshd_opt passwordauthentication)"
    echo "@@OK"
    ;;
keyonly-off)
    rm -f "$DROPIN"
    sshd_reload || die "sshd не перезагрузился"
    echo "@@PA $(sshd_opt passwordauthentication)"
    echo "@@OK"
    ;;
f2b-on)
    shift
    ign="127.0.0.1/8 ::1"
    for a in "$@"; do [[ "$a" =~ ^[0-9.]+(/[0-9]+)?$ ]] && ign="$ign $a"; done
    # Адрес, с которого подключилась программа, не баним: ошибка в пароле не отрежет вас от сервера.
    me=${SSH_CLIENT%% *}; [[ "$me" =~ ^[0-9.]+$ ]] && ign="$ign $me"
    if ! command -v fail2ban-client >/dev/null 2>&1; then
        export DEBIAN_FRONTEND=noninteractive
        O="-o Acquire::Retries=0 -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"
        apt-get -q $O install -y fail2ban >/tmp/awgc-f2b.log 2>&1 \
            || { apt-get -q $O update >/dev/null 2>&1; apt-get -q $O install -y fail2ban >/tmp/awgc-f2b.log 2>&1; } \
            || die "не удалось установить fail2ban: $(tail -3 /tmp/awgc-f2b.log | tr '\n' ' ')"
    fi
    ports=$(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | paste -sd, -)
    mkdir -p /etc/fail2ban/jail.d
    # backend = systemd: на Ubuntu 24.04 и Debian 12 нет /var/log/auth.log.
    cat > "$JAIL" <<EOF
# AmneziaWG Cascade: бан адресов, которые подбирают пароль к SSH.
[sshd]
enabled = true
backend = systemd
port = ${ports:-22}
maxretry = 5
findtime = 10m
bantime = 1h
bantime.increment = true
bantime.maxtime = 1w
ignoreip = $ign
EOF
    systemctl enable fail2ban >/dev/null 2>&1
    systemctl restart fail2ban || die "fail2ban не запустился: $(journalctl -u fail2ban -n 5 --no-pager -o cat | tr '\n' ' ')"
    for i in 1 2 3 4 5; do fail2ban-client status sshd >/dev/null 2>&1 && break; sleep 1; done
    fail2ban-client status sshd >/dev/null 2>&1 || die "fail2ban запустился, но правило для SSH не работает: $(journalctl -u fail2ban -n 5 --no-pager -o cat | tr '\n' ' ')"
    echo "@@OK"
    ;;
f2b-off)
    systemctl disable --now fail2ban >/dev/null 2>&1
    rm -f "$JAIL"
    echo "@@OK"
    ;;
*) echo "использование: $0 stats | keyonly-on | keyonly-off | f2b-on [адреса] | f2b-off"; exit 2 ;;
esac
