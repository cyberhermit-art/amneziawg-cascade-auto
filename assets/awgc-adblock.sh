#!/bin/bash
# Copyright (c) 2026 AACH
# SPDX-License-Identifier: MIT
#
# awgc-adblock.sh — блокировка рекламы и трекеров в DNS для пользователей VPN
# (сервер RU каскада). Работает сам по себе, файлы подключения не меняются:
#   - на адресе сервера RU в VPN работает dnsmasq со списком HaGeZi
#     (рекламные и следящие домены отвечают «нет такого домена»);
#   - обычные DNS-запросы пользователей (порт 53, на любой адрес) сервер
#     перенаправляет в этот dnsmasq;
#   - сам dnsmasq спрашивает Cloudflare (1.1.1.1) через выход каскада —
#     как пользователи спрашивали раньше;
#   - чтобы Android («Частный DNS: автоматически») и Chrome не обходили
#     блокировку через DNS-over-TLS/HTTPS к тем же адресам, такие соединения
#     к DNS из файлов подключения отклоняются — устройство само переходит на
#     обычный DNS. Свой частный DNS по имени (dns.google и т. п.) не трогаем.
# Если включены «Домены РФ» (awgc-dns), список подключается в их dnsmasq,
# а своя служба не запускается.
#
# Команды: enable [light|normal] | disable | update | apply | prepare | unprepare | status
set -u
export DEBIAN_FRONTEND=noninteractive
A=/root/awg; D=/etc/awgc-adblock
C=/etc/amnezia/amneziawg/awg0.conf
I=$A/awgsetup_cfg.init
ALLOW=$A/awgc-adblock-allow.txt     # свои исключения (домены, которые не блокировать)
LEVELF=$A/awgc-adblock.level
UP_DNS="1.1.1.1 1.0.0.1"
RULE_PRIO=9990                      # ip rule: запросы dnsmasq к UP_DNS — по таблице выхода

ADDR=$(sed -n -E 's/^Address[[:space:]]*=[[:space:]]*([0-9.]+)\/.*/\1/p' "$C" 2>/dev/null | head -1)
SUBNET=$(grep -oP '^CLIENT_SUBNET="\K[^"]+' $A/awg-routing.sh 2>/dev/null | head -1)
TABLE=$(grep -oP '^TABLE_ID=\K[0-9]+' $A/awg-routing.sh 2>/dev/null | head -1); TABLE=${TABLE:-100}

die() { echo "ОШИБКА: $*"; exit 1; }
level() { local l; l=$(cat "$LEVELF" 2>/dev/null); [ "$l" = light ] && echo light || echo normal; }
list_url() { [ "$(level)" = light ] && f=light || f=multi
    echo "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/dnsmasq/$f.txt"; }
dns_on() { systemctl is-active --quiet awgc-dns 2>/dev/null; }

# Адреса DNS из файлов подключения пользователей (и для новых — CLIENT_DNS).
client_dns() {
    { sed -n -E "s/^[[:space:]]*(export[[:space:]]+)?CLIENT_DNS=['\"]?([^'\"]*).*/\2/p" "$I" 2>/dev/null
      sed -n -E 's/^DNS[[:space:]]*=[[:space:]]*//p' $A/*.conf $A/clients/*.conf 2>/dev/null
      echo "$UP_DNS"; } | tr ', ' '\n\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | grep -vxF "${ADDR:-x}" | sort -u
}

# Скачать список: напрямую, не вышло — через выход каскада.
fetch() {
    local t i ok=1; t=$(mktemp)
    for i in "" "$(cat $A/awgc-exits/current 2>/dev/null || echo awg1)"; do
        if [ -n "$i" ]; then ip link show "$i" >/dev/null 2>&1 || continue; fi
        curl -fsS --retry 2 --connect-timeout 15 --max-time 120 ${i:+--interface $i} -o "$t" "$(list_url)" || continue
        # только строки local=/домен/ — заглушка провайдера или страница с ошибкой не пройдут
        grep -E '^local=/[A-Za-z0-9._-]+/$' "$t" | tr 'A-Z' 'a-z' | sort -u > "$t.ok"
        if [ "$(wc -l < "$t.ok")" -ge 20000 ]; then mv -f "$t.ok" "$D/list.conf"; ok=0; break; fi
        echo "WARN: список выглядит неполным ($(wc -l < "$t.ok") доменов) — не беру"
    done
    rm -f "$t" "$t.ok"
    [ $ok = 0 ] || echo "WARN: список не скачался — оставляю прежний"
    return $ok
}

# Итоговый файл: список минус исключения (исключение действует и на поддомены).
build() {
    mkdir -p "$D"
    [ -s "$D/list.conf" ] || return 1
    local a; a=$(mktemp)
    tr 'A-Z' 'a-z' < "$ALLOW" 2>/dev/null | sed -E 's/[[:space:]#].*$//; s/^\*?\.//; s/\.$//' \
        | grep -E '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' | sort -u > "$a"
    {
        echo "# создан awgc-adblock.sh: HaGeZi $(level), $(date '+%F')"
        awk -F/ -v af="$a" 'BEGIN { while ((getline l < af) > 0) al[l] = 1 }
                 { d = $2; while (1) { if (d in al) next; i = index(d, "."); if (!i) break; d = substr(d, i + 1) } print }' "$D/list.conf"
        # поддомен-исключение внутри заблокированной зоны: отвечать по-обычному
        while read -r d; do echo "server=/$d/#"; done < "$a"
    } > "$D/block.conf.new"
    rm -f "$a"
    mv -f "$D/block.conf.new" "$D/block.conf"
}

write_conf() {
    {
        echo "# DNS с блокировкой рекламы для пользователей VPN каскада (awgc-adblock.sh)"
        echo "port=53"
        echo "listen-address=$ADDR"
        echo "bind-dynamic"
        echo "no-resolv"
        echo "no-hosts"
        echo "cache-size=10000"
        for s in $UP_DNS; do echo "server=$s"; done
        echo "conf-file=$D/block.conf"
    } > "$D/dnsmasq.conf"
}

rules() { # $1: -A | -D
    local op=$1 r ip
    set -f
    local -a R=(
        "nat PREROUTING -i awg0 -s $SUBNET ! -d $ADDR -p udp --dport 53 -m comment --comment awgc-adblock -j DNAT --to-destination $ADDR:53"
        "nat PREROUTING -i awg0 -s $SUBNET ! -d $ADDR -p tcp --dport 53 -m comment --comment awgc-adblock -j DNAT --to-destination $ADDR:53"
    )
    for ip in $(client_dns); do
        R+=("filter FORWARD -i awg0 -s $SUBNET -d $ip -p tcp --dport 853 -m comment --comment awgc-adblock -j REJECT --reject-with tcp-reset")
        R+=("filter FORWARD -i awg0 -s $SUBNET -d $ip -p tcp --dport 443 -m comment --comment awgc-adblock -j REJECT --reject-with tcp-reset")
        R+=("filter FORWARD -i awg0 -s $SUBNET -d $ip -p udp --dport 443 -m comment --comment awgc-adblock -j REJECT")
    done
    for r in "${R[@]}"; do
        # shellcheck disable=SC2086
        set -- $r; local t=$1; shift
        if [ "$op" = -A ]; then
            iptables -t "$t" -C "$@" 2>/dev/null || iptables -t "$t" -I "$@"
        else
            while iptables -t "$t" -D "$@" 2>/dev/null; do :; done
        fi
    done
    set +f
}

# Все наши правила (и с устаревшими адресами DNS) — по комментарию.
rules_flush() {
    local t line
    for t in nat filter; do
        iptables -t "$t" -S 2>/dev/null | grep -- '--comment awgc-adblock' | sed 's/^-A /-D /' | while read -r line; do
            # shellcheck disable=SC2086
            iptables -t "$t" $line 2>/dev/null
        done
    done
}

prepare() {
    [ -n "$SUBNET" ] && [ -n "$ADDR" ] || die "каскад не настроен"
    rules_flush; rules -A
    for s in $UP_DNS; do ip rule add to "$s" lookup "$TABLE" priority $RULE_PRIO 2>/dev/null; done
    if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then
        ufw status | grep -q 'awgc-adblock' || {
            ufw allow in on awg0 to any port 53 proto udp comment awgc-adblock >/dev/null
            ufw allow in on awg0 to any port 53 proto tcp comment awgc-adblock >/dev/null
        }
    fi
    return 0
}

# Служба остановилась — убираем перенаправление, иначе DNS у пользователей пропадёт.
unprepare() {
    rules_flush
    for s in $UP_DNS; do while ip rule del to "$s" lookup "$TABLE" priority $RULE_PRIO 2>/dev/null; do :; done; done
    return 0
}

write_units() {
    cat > /etc/systemd/system/awgc-adblock.service <<EOF
[Unit]
Description=AmneziaWG Cascade: ad and tracker blocking DNS for VPN users
After=awg-quick@awg0.service awg-routing.service network-online.target

[Service]
Type=simple
ExecStartPre=/bin/bash $A/awgc-adblock.sh prepare
ExecStart=/usr/sbin/dnsmasq -k --conf-file=$D/dnsmasq.conf
ExecStopPost=/bin/bash $A/awgc-adblock.sh unprepare
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
    cat > /etc/systemd/system/awgc-adblock-update.service <<EOF
[Unit]
Description=AmneziaWG Cascade: update ad blocking list

[Service]
Type=oneshot
ExecStart=/bin/bash $A/awgc-adblock.sh update
EOF
    cat > /etc/systemd/system/awgc-adblock-update.timer <<EOF
[Unit]
Description=AmneziaWG Cascade: weekly update of ad blocking list

[Timer]
OnCalendar=weekly
RandomizedDelaySec=6h
Persistent=true

[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
}

# С «Доменами РФ» список подключается в их dnsmasq (awgc-dns.sh читает $D/block.conf).
restart_dns() {
    if dns_on; then
        systemctl disable --now awgc-adblock >/dev/null 2>&1
        unprepare
        bash $A/awgc-dns.sh apply >/dev/null 2>&1 || systemctl restart awgc-dns
    else
        write_conf
        systemctl enable awgc-adblock >/dev/null 2>&1
        systemctl restart awgc-adblock || die "служба не запустилась: $(journalctl -u awgc-adblock -n 5 --no-pager -o cat | tr '\n' ' ')"
    fi
}

running() {
    local i
    for i in 1 2 3 4 5 6 7 8 9 10; do
        ss -lun 2>/dev/null | grep -q "$ADDR:53 " && return 0
        sleep 1
    done
    return 1
}

case "${1:-}" in
enable)
    [ -n "$SUBNET" ] || die "сначала нужен настроенный каскад"
    [ -n "$ADDR" ] || die "не найден адрес сервера в $C"
    case "${2:-normal}" in light) echo light > "$LEVELF" ;; *) echo normal > "$LEVELF" ;; esac
    if ! [ -x /usr/sbin/dnsmasq ]; then
        echo "== Ставлю dnsmasq"
        O="-o Acquire::Retries=0 -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"
        apt-get -qq $O install -y dnsmasq-base >/dev/null 2>&1 \
            || { apt-get -qq $O update >/dev/null 2>&1; apt-get -qq $O install -y dnsmasq-base >/dev/null 2>&1; } \
            || die "не удалось установить dnsmasq-base"
    fi
    mkdir -p "$D"; touch "$ALLOW"
    echo "== Скачиваю список HaGeZi ($(level))"
    fetch || [ -s "$D/list.conf" ] || die "список блокировки не скачался ни напрямую, ни через выход"
    build || die "не удалось собрать список"
    write_units
    restart_dns
    running || die "DNS на $ADDR:53 не отвечает: $(journalctl -u awgc-adblock -n 5 --no-pager -o cat 2>/dev/null | tr '\n' ' ')"
    systemctl enable --now awgc-adblock-update.timer >/dev/null 2>&1
    # проверка: рекламный домен блокируется, обычный — разрешается
    if command -v dig >/dev/null; then
        echo "@@TESTAD $(dig +short +time=3 @"$ADDR" doubleclick.net 2>/dev/null | head -1)"
        echo "@@TESTOK $(dig +short +time=5 @"$ADDR" example.com 2>/dev/null | grep -E '^[0-9.]+$' | head -1)"
    fi
    echo "@@OK"
    ;;
apply)  # исключения поменялись
    [ -s "$D/list.conf" ] || die "блокировка не включена"
    build && restart_dns && echo "@@OK"
    ;;
update)
    [ -s "$D/list.conf" ] || exit 0
    fetch && build && restart_dns
    exit 0
    ;;
disable)
    systemctl disable --now awgc-adblock awgc-adblock-update.timer >/dev/null 2>&1
    unprepare
    rm -f /etc/systemd/system/awgc-adblock.service /etc/systemd/system/awgc-adblock-update.service /etc/systemd/system/awgc-adblock-update.timer
    systemctl daemon-reload
    if command -v ufw >/dev/null; then
        while ufw status numbered 2>/dev/null | grep -q awgc-adblock; do
            n=$(ufw status numbered | grep awgc-adblock | head -1 | sed -E 's/^\[ *([0-9]+)\].*/\1/')
            yes | ufw delete "$n" >/dev/null 2>&1 || break
        done
    fi
    rm -rf "$D"
    dns_on && { bash $A/awgc-dns.sh apply >/dev/null 2>&1 || systemctl restart awgc-dns; }
    echo "@@OK"
    ;;
prepare) prepare ;;
unprepare) unprepare ;;
status)
    if [ -s "$D/list.conf" ]; then
        echo "@@ON 1"
        echo "@@LEVEL $(level)"
        echo "@@DOMAINS $(grep -c '^local=' "$D/block.conf" 2>/dev/null)"
        echo "@@UPDATED $(stat -c %Y "$D/list.conf" 2>/dev/null)"
        if dns_on; then echo "@@MODE dns"; echo "@@ACTIVE $(systemctl is-active awgc-dns 2>/dev/null)"
        else echo "@@MODE own"; echo "@@ACTIVE $(systemctl is-active awgc-adblock 2>/dev/null)"; fi
    else
        echo "@@ON 0"
    fi
    echo "@@ALLOW $(grep -cvE '^[[:space:]]*(#|$)' "$ALLOW" 2>/dev/null || echo 0)"
    ;;
*) echo "использование: $0 enable [light|normal] | disable | update | apply | status"; exit 2 ;;
esac
