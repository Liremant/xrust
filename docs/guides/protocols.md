# Протоколы и серверный ECH

Готовые примеры конфигурации (inbound + outbound) для протоколов и TLS-расширений, добавленных в **XRUST** сверх оригинального Xray-core.

## Содержание

- [AnyTLS](#anytls)
- [TUIC v5](#tuic-v5)
- [ShadowTLS v3](#shadowtls-v3)
- [NaiveProxy (H2 / H3)](#naiveproxy-h2--h3)
- [Mieru (TCP / UDP)](#mieru-tcp--udp)
- [ShadowQUIC](#shadowquic)
- [Серверный ECH (`echServerKeys`)](#серверный-ech-echserverkeys)

---

## AnyTLS

Протокол с адаптивной схемой паддинга (`paddingScheme`) и пулом простаивающих сессий (`idleSessionTimeout`, `minIdleSession`) для защиты от анализа размеров пакетов и снижения задержки на повторных подключениях.

### Сервер (inbound)

```json
{
  "inbounds": [
    {
      "tag": "anytls-in",
      "listen": "0.0.0.0",
      "port": 8443,
      "protocol": "anytls",
      "settings": {
        "users": [
          {
            "name": "alice@example.com",
            "password": "STRONG_ANYTLS_PASSWORD"
          }
        ],
        "paddingScheme": [
          "stop=8",
          "0=30-30",
          "1=100-400",
          "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000",
          "3=9-9,500-1000",
          "4=500-1000",
          "5=500-1000",
          "6=500-1000",
          "7=500-1000"
        ]
      },
      "streamSettings": {
        "security": "tls",
        "tlsSettings": {
          "certificates": [
            {
              "certificateFile": "/etc/ssl/example.com/fullchain.pem",
              "keyFile": "/etc/ssl/example.com/privkey.pem"
            }
          ]
        }
      }
    }
  ]
}
```

### Клиент (outbound)

```json
{
  "outbounds": [
    {
      "tag": "anytls-out",
      "protocol": "anytls",
      "settings": {
        "server": "proxy.example.com",
        "port": 8443,
        "password": "STRONG_ANYTLS_PASSWORD",
        "idleSessionCheckInterval": 30,
        "idleSessionTimeout": 30,
        "minIdleSession": 2
      },
      "streamSettings": {
        "security": "tls",
        "tlsSettings": {
          "serverName": "proxy.example.com",
          "fingerprint": "chrome"
        }
      }
    }
  ]
}
```

| Поле | Где | Описание |
| --- | --- | --- |
| `paddingScheme` | inbound | Массив правил паддинга по индексам пакетов |
| `idleSessionCheckInterval` | outbound | Интервал проверки пула idle-сессий (сек) |
| `idleSessionTimeout` | outbound | Тайм-аут жизни неактивной сессии в пуле (сек) |
| `minIdleSession` | outbound | Минимальное число прогретых idle-сессий |

---

## TUIC v5

QUIC-протокол с поддержкой выбора алгоритма управления перегрузкой (`congestionControl`), режима ретрансляции UDP (`udpRelayMode`: `native` через QUIC datagrams RFC 9221 или `quic` через однонаправленные потоки) и 0-RTT (`zeroRttHandshake`).

### Сервер (inbound)

```json
{
  "inbounds": [
    {
      "tag": "tuic-in",
      "listen": "0.0.0.0",
      "port": 443,
      "protocol": "tuic",
      "settings": {
        "users": [
          {
            "uuid": "11111111-1111-1111-1111-111111111111",
            "password": "STRONG_TUIC_PASSWORD",
            "email": "alice@example.com"
          }
        ],
        "alpn": ["h3"],
        "congestionControl": "bbr",
        "udpRelayMode": "native",
        "zeroRttHandshake": true,
        "authTimeoutSecs": 3,
        "maxIdleTimeSecs": 30,
        "udpIdleSecs": 60,
        "maxExternalPacketSize": 1500
      },
      "streamSettings": {
        "security": "tls",
        "tlsSettings": {
          "rejectUnknownSni": true,
          "certificates": [
            {
              "certificateFile": "/etc/ssl/example.com/fullchain.pem",
              "keyFile": "/etc/ssl/example.com/privkey.pem"
            }
          ]
        }
      }
    }
  ]
}
```

### Клиент (outbound)

```json
{
  "outbounds": [
    {
      "tag": "tuic-out",
      "protocol": "tuic",
      "settings": {
        "server": "proxy.example.com",
        "port": 443,
        "uuid": "11111111-1111-1111-1111-111111111111",
        "password": "STRONG_TUIC_PASSWORD",
        "sni": "proxy.example.com",
        "alpn": ["h3"],
        "congestionControl": "bbr",
        "udpRelayMode": "native",
        "zeroRttHandshake": true,
        "heartbeatSecs": 10,
        "maxIdleTimeSecs": 30
      }
    }
  ]
}
```

Допустимые значения:
- `congestionControl`: `"bbr"`, `"cubic"` (по умолчанию), `"new_reno"`.
- `udpRelayMode`: `"native"` (по умолчанию, QUIC datagrams) или `"quic"` (QUIC streams).

---

## ShadowTLS v3

Обёртка, выполняющая настоящее TLS 1.3 рукопожатие с внешним сервером (`handshake`) и прозрачно перенаправляющая неавторизованных клиентов на него. Поддерживает `strictMode`, маршрутизацию по SNI (`handshakeForServerName`) и `wildcardSni` (`"off"`, `"authed"`, `"all"`).

### Сервер (inbound)

```json
{
  "inbounds": [
    {
      "tag": "shadowtls-in",
      "listen": "0.0.0.0",
      "port": 443,
      "protocol": "shadowtls",
      "settings": {
        "users": [
          {
            "name": "alice@example.com",
            "password": "STRONG_SHADOWTLS_PASSWORD"
          }
        ],
        "handshake": {
          "server": "www.microsoft.com",
          "port": 443
        },
        "handshakeForServerName": {
          "cdn.example.com": {
            "server": "cdn.example.com",
            "port": 443
          }
        },
        "strictMode": true,
        "wildcardSni": "authed"
      }
    }
  ]
}
```

### Клиент (outbound)

```json
{
  "outbounds": [
    {
      "tag": "shadowtls-out",
      "protocol": "shadowtls",
      "settings": {
        "server": "proxy.example.com",
        "port": 443,
        "password": "STRONG_SHADOWTLS_PASSWORD",
        "serverName": "www.microsoft.com",
        "strictMode": true
      }
    }
  ]
}
```

---

## NaiveProxy (H2 / H3)

Прокси поверх HTTP/2 (`"h2"`) или HTTP/3 (`"h3"`) с мимикрией под стек Chrome, поддержкой адаптивного паддинга (`padding`) и произвольных заголовков (`extraHeaders`).

### Сервер (inbound)

```json
{
  "inbounds": [
    {
      "tag": "naive-in",
      "listen": "0.0.0.0",
      "port": 443,
      "protocol": "naive",
      "settings": {
        "transport": "h2",
        "users": [
          {
            "username": "alice",
            "password": "STRONG_NAIVE_PASSWORD",
            "email": "alice@example.com"
          }
        ],
        "padding": true,
        "extraHeaders": {
          "Server": "nginx"
        }
      },
      "streamSettings": {
        "security": "tls",
        "tlsSettings": {
          "alpn": ["h2"],
          "certificates": [
            {
              "certificateFile": "/etc/ssl/example.com/fullchain.pem",
              "keyFile": "/etc/ssl/example.com/privkey.pem"
            }
          ]
        }
      }
    }
  ]
}
```

### Клиент (outbound)

```json
{
  "outbounds": [
    {
      "tag": "naive-out",
      "protocol": "naive",
      "settings": {
        "server": "proxy.example.com",
        "port": 443,
        "username": "alice",
        "password": "STRONG_NAIVE_PASSWORD",
        "transport": "h2",
        "padding": true,
        "sni": "proxy.example.com",
        "extraHeaders": {
          "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"
        }
      }
    }
  ]
}
```

Для работы по HTTP/3 поверх QUIC укажите `"transport": "h3"` и `"alpn": ["h3"]`.

---

## Mieru (TCP / UDP)

Симметричный зашифрованный протокол с поддержкой TCP и UDP, настраиваемым `mtu` и уровнями мультиплексирования (`multiplexing`: `"off"`, `"low"`, `"middle"`, `"high"`).

### Сервер (inbound)

```json
{
  "inbounds": [
    {
      "tag": "mieru-in",
      "listen": "0.0.0.0",
      "port": 20123,
      "protocol": "mieru",
      "settings": {
        "users": [
          {
            "name": "alice",
            "password": "STRONG_MIERU_PASSWORD"
          }
        ],
        "transport": "tcp",
        "mtu": 1400,
        "replayWindowSecs": 120
      }
    }
  ]
}
```

### Клиент (outbound)

```json
{
  "outbounds": [
    {
      "tag": "mieru-out",
      "protocol": "mieru",
      "settings": {
        "server": "proxy.example.com",
        "port": 20123,
        "username": "alice",
        "password": "STRONG_MIERU_PASSWORD",
        "transport": "tcp",
        "multiplexing": "middle",
        "mtu": 1400
      }
    }
  ]
}
```

Для UDP-транспорта замените `"transport": "tcp"` на `"transport": "udp"`.

---

## ShadowQUIC

QUIC-протокол с JLS-аутентификацией, привязанной к `serverName`, поддержкой 0-RTT (`zeroRtt`), ретрансляцией UDP поверх QUIC-потоков (`overStream`) и скрытым `fallback` для неавторизованных проб.

### Сервер (inbound)

```json
{
  "inbounds": [
    {
      "tag": "shadowquic-in",
      "listen": "0.0.0.0",
      "port": 443,
      "protocol": "shadowquic",
      "settings": {
        "users": [
          {
            "username": "alice",
            "password": "STRONG_SHADOWQUIC_PASSWORD",
            "email": "alice@example.com"
          }
        ],
        "serverName": "www.example.com",
        "alpn": ["h3"],
        "congestionControl": "bbr",
        "zeroRtt": true,
        "overStream": false,
        "fallback": "127.0.0.1:8443"
      },
      "streamSettings": {
        "security": "tls",
        "tlsSettings": {
          "certificates": [
            {
              "certificateFile": "/etc/ssl/example.com/fullchain.pem",
              "keyFile": "/etc/ssl/example.com/privkey.pem"
            }
          ]
        }
      }
    }
  ]
}
```

### Клиент (outbound)

```json
{
  "outbounds": [
    {
      "tag": "shadowquic-out",
      "protocol": "shadowquic",
      "settings": {
        "server": "proxy.example.com",
        "port": 443,
        "username": "alice",
        "password": "STRONG_SHADOWQUIC_PASSWORD",
        "serverName": "www.example.com",
        "alpn": ["h3"],
        "congestionControl": "bbr",
        "zeroRtt": true,
        "overStream": false,
        "keepAliveSecs": 15,
        "maxIdleTimeSecs": 30
      }
    }
  ]
}
```

---

## Серверный ECH (`echServerKeys`)

XRUST поддерживает расшифровку **TLS Encrypted Client Hello (ECH, RFC 9849)** прямо на входящем TLS-соединении. Поле `echServerKeys` внутри `streamSettings.tlsSettings` принимает:

1. **Путь к файлу** с PEM- или base64-ключами (например, `"/etc/xrust/ech-keys.pem"`).
2. **Встроенный PEM** (`"-----BEGIN ECH KEYS-----\n..."`).
3. **Встроенную base64-строку** ECH key-set.

```json
{
  "inbounds": [
    {
      "tag": "vless-tls-ech",
      "listen": "0.0.0.0",
      "port": 443,
      "protocol": "vless",
      "settings": {
        "clients": [
          { "id": "11111111-1111-1111-1111-111111111111", "email": "alice@example.com" }
        ],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "xhttp",
        "security": "tls",
        "tlsSettings": {
          "alpn": ["h2", "http/1.1"],
          "echServerKeys": "/etc/xrust/ech-keys.pem",
          "certificates": [
            {
              "certificateFile": "/etc/ssl/outer.example.com/fullchain.pem",
              "keyFile": "/etc/ssl/outer.example.com/privkey.pem"
            },
            {
              "certificateFile": "/etc/ssl/inner.example.com/fullchain.pem",
              "keyFile": "/etc/ssl/inner.example.com/privkey.pem"
            }
          ]
        }
      }
    }
  ]
}
```

> **Совет:** добавьте в `certificates` сертификат и для внешнего (`public_name`) домена, и для внутреннего (скрытого) домена — при неуспешной расшифровке ECH клиент получит валидный внешний сертификат и `retry_configs`, а при успешной — внутренний сертификат по SNI.
