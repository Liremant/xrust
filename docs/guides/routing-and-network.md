# Маршрутизация, TUN, TPROXY и клиентские группы

Примеры конфигурации для расширенной маршрутизации (`.srs`, процессы), прозрачного проксирования (Linux `TPROXY` / `autoRedirect`, Desktop TUN `autoRoute`), клиентских подписок с `proxyGroups`, а также универсальных `sendThrough` и `mux`/`smux`.

## Содержание

- [Бинарные `.srs` rule-sets](#бинарные-srs-rule-sets)
- [Маршрутизация по процессам (`processName`, `packageName`, `uid`)](#маршрутизация-по-процессам-processname-packagename-uid)
- [Linux `TPROXY` и `autoRedirect` (nftables)](#linux-tproxy-и-autoredirect-nftables)
- [Desktop TUN `autoRoute` (Linux / macOS / Windows)](#desktop-tun-autoroute-linux--macos--windows)
- [Клиентские подписки и `proxyGroups`](#клиентские-подписки-и-proxygroups)
- [Расширенные `sendThrough` и `mux` / `smux`](#расширенные-sendthrough-и-mux--smux)

---

## Бинарные `.srs` rule-sets

XRUST поддерживает бинарные наборы правил sing-box (`.srs`, v1–v3) — как локальные файлы, так и удалённые URL с автоматическим обновлением по `updateInterval`. Они работают параллельно с классическими `geoip:` и `geosite:`.

```json
{
  "routing": {
    "domainStrategy": "IPIfNonMatch",
    "ruleSets": [
      {
        "tag": "local-ads",
        "type": "local",
        "format": "binary",
        "path": "/etc/xrust/rules/geosite-category-ads-all.srs"
      },
      {
        "tag": "remote-ru-ip",
        "type": "remote",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs",
        "updateInterval": "24h",
        "downloadDetour": "proxy"
      }
    ],
    "rules": [
      {
        "type": "field",
        "ruleSet": ["local-ads"],
        "outboundTag": "block"
      },
      {
        "type": "field",
        "ruleSet": ["remote-ru-ip"],
        "outboundTag": "direct"
      },
      {
        "type": "field",
        "domain": ["geosite:private"],
        "ip": ["geoip:private"],
        "outboundTag": "direct"
      }
    ]
  }
}
```

---

## Маршрутизация по процессам (`processName`, `packageName`, `uid`)

На клиентских устройствах (Linux, macOS, Windows) правила маршрутизации могут матчить трафик по имени исполняемого файла (`processName`), имени пакета (`packageName`) или идентификатору пользователя ОС (`uid`).

```json
{
  "routing": {
    "rules": [
      {
        "type": "field",
        "processName": ["qbittorrent", "transmission-daemon"],
        "outboundTag": "direct"
      },
      {
        "type": "field",
        "packageName": ["com.whatsapp", "org.telegram.messenger"],
        "outboundTag": "proxy"
      },
      {
        "type": "field",
        "uid": [1000, 1001],
        "outboundTag": "proxy"
      }
    ]
  }
}
```

---

## Linux `TPROXY` и `autoRedirect` (nftables)

На Linux XRUST умеет автоматически настраивать правила `nftables` и policy routing (`ip rule` / `ip route`) для прозрачного перехвата TCP и UDP через `TPROXY` (или TCP через `REDIRECT`), избавляя от ручного написания скриптов маршрутизации.

### Конфигурация

```json
{
  "autoRedirect": {
    "enabled": true,
    "mode": "tproxy",
    "tproxyPort": 12345,
    "fwmark": 1,
    "routeTable": 100,
    "bypassMark": 255,
    "tableName": "xrust_tproxy",
    "enableIpv6": true,
    "enableUdp": true,
    "dnsHijackPort": 1053,
    "bypassCidrs": [
      "10.0.0.0/8",
      "127.0.0.0/8",
      "172.16.0.0/12",
      "192.168.0.0/16",
      "fc00::/7"
    ],
    "interfaces": ["eth0", "br-lan"]
  },
  "inbounds": [
    {
      "tag": "tproxy-in",
      "listen": "::",
      "port": 12345,
      "protocol": "dokodemo-door",
      "settings": {
        "network": "tcp,udp",
        "followRedirect": true
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"]
      },
      "streamSettings": {
        "sockopt": {
          "tproxy": "tproxy"
        }
      }
    }
  ],
  "outbounds": [
    {
      "tag": "direct",
      "protocol": "freedom",
      "streamSettings": {
        "sockopt": {
          "mark": 255
        }
      }
    }
  ]
}
```

### Требования к правам и systemd

Для работы `TPROXY` и автоматической установки правил `nftables` процессу требуются права `root` или capabilities `CAP_NET_ADMIN` + `CAP_NET_RAW`:

```ini
[Service]
ExecStart=/usr/local/bin/xrust run -c /etc/xrust/config.json
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
```

> **Важно:** обязательно выставляйте `"mark": 255` (совпадающий с `autoRedirect.bypassMark`) в `streamSettings.sockopt` у всех исходящих (`outbounds`), чтобы трафик самого `xrust` не попадал обратно в петлю `TPROXY`.

---

## Desktop TUN `autoRoute` (Linux / macOS / Windows)

Нативный `tun`-инбаунд с блоком `autoRoute` автоматически поднимает виртуальный интерфейс (`tun0` на Linux, `utun` на macOS, `wintun` на Windows), назначает IP-адреса, системный DNS и маршруты по умолчанию (с исключениями `excludeCidrs`).

```json
{
  "inbounds": [
    {
      "tag": "tun-in",
      "protocol": "tun",
      "settings": {
        "name": "xrust0",
        "MTU": 1500,
        "autoRoute": {
          "enabled": true,
          "interfaceName": "xrust0",
          "inet4Address": "172.19.0.1/30",
          "inet6Address": "fdfe:dcba:9876::1/126",
          "mtu": 1500,
          "strictRoute": true,
          "autoDetectInterface": true,
          "excludeCidrs": [
            "10.0.0.0/8",
            "192.168.0.0/16"
          ],
          "dnsServers": [
            "172.19.0.2"
          ]
        }
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"]
      }
    }
  ]
}
```

- **Linux:** требуется `root` или `CAP_NET_ADMIN` и `/dev/net/tun`.
- **macOS:** требуется `root` (`sudo`); имя интерфейса `utun` назначается ядром автоматически.
- **Windows:** требуется запуск от имени Администратора и наличие `wintun.dll` рядом с бинарником.

---

## Клиентские подписки и `proxyGroups`

XRUST поддерживает загрузку подписок (`proxyProviders` — base64 или плоский список URI `vless://`, `ss://`, `hysteria2://`, `tuic://`, `anytls://`) и группы выбора прокси (`proxyGroups`):

- `select` — ручной выбор (переключается на лету через Clash REST API `PUT /proxies/:name`).
- `url-test` — автоматический выбор узла с минимальной задержкой в пределах `tolerance`.
- `fallback` — первый живой узел по порядку.
- `load-balance` — балансировка (round-robin) по всем живым узлам.

```json
{
  "proxyProviders": [
    {
      "name": "main-sub",
      "type": "http",
      "url": "https://sub.example.com/api/v1/client/subscribe?token=SECRET",
      "interval": 3600
    },
    {
      "name": "local-nodes",
      "type": "file",
      "path": "/etc/xrust/nodes.txt",
      "interval": 300
    }
  ],
  "proxyGroups": [
    {
      "name": "PROXY",
      "type": "select",
      "proxies": ["AUTO-FAST", "FAILOVER", "direct"],
      "use": ["main-sub"]
    },
    {
      "name": "AUTO-FAST",
      "type": "url-test",
      "use": ["main-sub"],
      "url": "https://www.gstatic.com/generate_204",
      "interval": 300,
      "tolerance": 50,
      "lazy": true
    },
    {
      "name": "FAILOVER",
      "type": "fallback",
      "use": ["main-sub", "local-nodes"],
      "url": "https://www.gstatic.com/generate_204",
      "interval": 180
    },
    {
      "name": "BALANCED",
      "type": "load-balance",
      "proxies": ["eu-de-1", "eu-nl-1", "eu-fi-1"],
      "url": "https://www.gstatic.com/generate_204",
      "interval": 300
    }
  ]
}
```

---

## Расширенные `sendThrough` и `mux` / `smux`

### `sendThrough` на любых outbound-протоколах

Поле `sendThrough` (исходящий локальный IPv4/IPv6-адрес) поддерживается не только в `freedom`, но и на любых исходящих протоколах (`vless`, `shadowsocks`, `hysteria2`, `tuic`, `anytls`, `shadowtls`, `naive`, `mieru`, `shadowquic`):

```json
{
  "outbounds": [
    {
      "tag": "vless-egress-ip2",
      "protocol": "vless",
      "sendThrough": "203.0.113.25",
      "settings": {
        "address": "proxy.example.com",
        "port": 443,
        "id": "11111111-1111-1111-1111-111111111111",
        "encryption": "none"
      },
      "mux": {
        "enabled": true,
        "maxInnerConns": 8,
        "xudpMaxInnerConns": 16,
        "xudpProxyUDP443": "reject",
        "maxReuseTimes": 64,
        "xudpMaxReuseTimes": 128
      }
    }
  ]
}
```

Для нативного **SMUX v1** (sing-mux) используйте блок `smux` вместо `mux`:

```json
{
  "outbounds": [
    {
      "tag": "ss-smux",
      "protocol": "shadowsocks",
      "sendThrough": "203.0.113.25",
      "settings": {
        "address": "ss.example.com",
        "port": 8388,
        "method": "2022-blake3-aes-128-gcm",
        "password": "<BASE64_KEY>"
      },
      "smux": {
        "enabled": true,
        "protocol": "smux",
        "padding": true,
        "onlyTcp": false,
        "maxConnections": 4,
        "minStreams": 4
      }
    }
  ]
}
```
