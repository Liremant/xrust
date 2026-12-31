# Шейпер скорости (`shaper`), Torrent Blocker (`tblocker`) и `io_uring`

Подробные инструкции по развороту ограничения скорости (локально и в кластере через Redis), встроенного блокировщика торрентов (`tblocker`) и экспериментального Linux `io_uring`.

## Содержание

- [Шейпер скорости (`speedLimit`)](#шейпер-скорости-speedlimit)
  - [Локальный режим (`speedScope: "local"`)](#локальный-режим-speedscope-local)
  - [Глобальный кластерный режим через Redis (`speedScope: "global"`)](#глобальный-кластерный-режим-через-redis-speedscope-global)
  - [Развёртывание Redis (скрипт и Docker Compose)](#развёртывание-redis-скрипт-и-docker-compose)
- [Torrent Blocker (`tblocker`)](#torrent-blocker-tblocker)
  - [Локальный режим (`banScope: "local"`)](#локальный-режим-banscope-local)
  - [Глобальный режим (`banScope: "global"`)](#глобальный-режим-banscope-global)
- [Экспериментальный Linux `io_uring`](#экспериментальный-linux-io_uring)

---

## Шейпер скорости (`speedLimit`)

Лимит общий на все TCP- и UDP-соединения одного пользователя (ключ — `email`, при его отсутствии — UUID). Скачивание и отдача ограничиваются раздельно (`"100Mbit"` = до 100 Мбит/с в каждую сторону).

Приоритет применения: **поля клиента → `policy.levels.<level>` → `policy.levels."0"` → `policy.speedLimit`**. Снять лимит с отдельного клиента можно через `"speedLimit": "0"`.

### Локальный режим (`speedScope: "local"`)

```json
{
  "policy": {
    "speedScope": "local",
    "levels": {
      "0": {
        "speedLimit": "50Mbit",
        "speedBurst": "2MiB"
      },
      "1": {
        "downlinkSpeedLimit": "300Mbit",
        "uplinkSpeedLimit": "100Mbit",
        "speedBurst": "4MiB"
      }
    }
  },
  "inbounds": [
    {
      "tag": "vless-in",
      "listen": "0.0.0.0",
      "port": 443,
      "protocol": "vless",
      "settings": {
        "clients": [
          { "id": "11111111-1111-1111-1111-111111111111", "email": "basic@example.com" },
          { "id": "22222222-2222-2222-2222-222222222222", "email": "plus@example.com", "level": 1 },
          { "id": "33333333-3333-3333-3333-333333333333", "email": "admin@example.com", "speedLimit": "0" }
        ],
        "decryption": "none"
      }
    }
  ]
}
```

> **Для Remnawave:** панель оставляет в `policy` только уровень `"0"`, поэтому задавайте лимит в `policy.levels."0"`.

### Глобальный кластерный режим через Redis (`speedScope: "global"`)

В режиме `"global"` ноды XRUST обмениваются снимками текущего спроса через встроенный асинхронный RESP2-клиент (`shaper_sync`) и делят общий лимит пользователя пропорционально реальной нагрузке на каждой ноде:
- Если пользователь качает с одной ноды — получает 100% лимита.
- Если с нескольких нод одновременно — квота делится пропорционально спросу (с минимальным порогом 16 КиБ/с).
- При потере связи с Redis (тайм-аут I/O 2 сек) соединения **не рвутся** — нода откатывается на локальный лимит и переподключается в фоне.

```json
{
  "policy": {
    "speedScope": "global",
    "speedRedis": {
      "url": "rediss://xrust:STRONG_REDIS_PASSWORD@10.8.0.1:6379/0",
      "nodeId": "eu-nl-01",
      "keyPrefix": "xrust:speed:",
      "syncIntervalMs": 1000,
      "ttlSec": 4
    },
    "levels": {
      "0": {
        "downlinkSpeedLimit": "200Mbit",
        "uplinkSpeedLimit": "100Mbit",
        "speedBurst": "2MiB"
      }
    }
  }
}
```

### Развёртывание Redis (скрипт и Docker Compose)

#### Вариант 1: Готовый скрипт (рекомендуется)

Поднимает изолированный `redis:7-alpine` с отключённым `default`, ACL-пользователем только на префикс `xrust:speed:*` и без записи на диск:

```sh
sudo ./deploy/setup-speed-redis.sh --bind 10.8.0.1
```

#### Вариант 2: Ручной `docker-compose.yml`

```yaml
services:
  xrust-speed-redis:
    image: redis:7-alpine
    restart: unless-stopped
    ports:
      - "10.8.0.1:6379:6379"
    command:
      - redis-server
      - --save
      - ""
      - --appendonly
      - "no"
      - --maxmemory
      - "128mb"
      - --maxmemory-policy
      - "allkeys-lru"
      - --aclfile
      - "/etc/redis/users.acl"
    volumes:
      - ./users.acl:/etc/redis/users.acl:ro
```

Файл `users.acl`:

```text
user default off
user xrust on >STRONG_REDIS_PASSWORD ~xrust:speed:* +@read +@write +@keyspace +ping +select
```

> **Рекомендация:** связывайте ноды с Redis по частной сети (WireGuard / VLAN) и привязывайте порт к внутреннему IP. При подключении через публичный интернет используйте TLS (`rediss://...`).

---

## Torrent Blocker (`tblocker`)

Встроенный блокировщик торрент-трафика работает прямо в `routing.rules[]`. Для распознавания `bittorrent` на входе обязательно включите `"sniffing": {"enabled": true}` (без `metadataOnly: true`).

### Локальный режим (`banScope: "local"`)

Блокирует соединение, временно банит пользователя в памяти ноды и отправляет отчёт в Remnanode (`webhook`):

```json
{
  "outbounds": [
    { "tag": "direct", "protocol": "freedom" },
    { "tag": "TORRENT", "protocol": "freedom", "settings": { "firewall": [{ "action": "block" }] } }
  ],
  "routing": {
    "rules": [
      {
        "type": "field",
        "protocol": ["bittorrent"],
        "outboundTag": "TORRENT",
        "action": ["blockTraffic", "banUser"],
        "userBanDuration": "30m",
        "banScope": "local",
        "webhook": {
          "url": "http://127.0.0.1:61750/tblocker",
          "deduplication": 60
        }
      }
    ]
  }
}
```

### Глобальный режим (`banScope: "global"`)

Помимо локального обрыва трафика отправляет HTTP/HTTPS-хук (`globalBan`) в вашу панель или API для блокировки пользователя на всех нодах кластера:

```json
{
  "routing": {
    "rules": [
      {
        "type": "field",
        "protocol": ["bittorrent"],
        "outboundTag": "TORRENT",
        "action": ["blockTraffic", "banUser"],
        "userBanDuration": "1h30m",
        "banScope": "global",
        "globalBan": {
          "url": "https://panel.example.com/api/internal/torrent-ban/{uuid}",
          "method": "POST",
          "token": "YOUR_SECRET_BEARER_TOKEN",
          "headers": {
            "X-Node-Name": "de-fra-01"
          },
          "body": "{\"email\":\"{email}\",\"uuid\":\"{uuid}\",\"ip\":\"{ip}\",\"durationSec\":{duration}}",
          "deduplication": 120
        }
      }
    ]
  }
}
```

Поддерживаемые действия в `action`: `blockTraffic`, `banUser`, `banIP`. Единицы длительности бана: `s`, `m`, `h`, `d` (можно комбинировать, например `"1d12h"`).

---

## Экспериментальный Linux `io_uring`

XRUST включает экспериментальный путь копирования данных через Linux `io_uring` (по умолчанию **выключен**).

### Включение через переменную окружения

```sh
XRUST_IO_URING=1 ./xrust run -c config.json
```

### Тонкая настройка в `config.json`

```json
{
  "ioUring": {
    "enabled": true,
    "ring_entries": 256,
    "sqpoll": false,
    "buf_size": 32768,
    "registered_buffers": 16
  }
}
```

| Поле | Описание | Допустимые значения |
| --- | --- | --- |
| `enabled` | Включить `io_uring` | `false` (по умолчанию) / `true` |
| `ring_entries` | Размер очереди отправки (SQ) | степень двойки `2..=4096` |
| `sqpoll` | Ядерный поток опроса `IORING_SETUP_SQPOLL` (при `EPERM` откатывается автоматически) | `false` / `true` |
| `buf_size` | Размер буфера копирования в байтах | `4096..=1048576` (4 КиБ – 1 МиБ) |
| `registered_buffers` | Число фиксированных буферов `IORING_REGISTER_BUFFERS` (`0` — отключить) | `0..=64` |

### Требования к ядру Linux

- **Ядро Linux 5.10+** (рекомендуется **6.1+** для стабильной работы с сетевыми сокетами и `IORING_REGISTER_BUFFERS`).
- В Docker-контейнерах убедитесь, что seccomp-профиль не блокирует системные вызовы `io_uring_setup`, `io_uring_enter`, `io_uring_register` (при необходимости используйте `security_opt: ["seccomp:unconfined"]` или кастомный профиль).
- Для `sqpoll: true` обычно требуется `CAP_SYS_NICE` или `root` (без них ядро безопасно откатывается на обычный режим `io_uring`).
