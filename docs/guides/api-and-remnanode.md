# API, Remnanode и веб-дашборды (Clash REST API)

XRUST поддерживает переключение типа API одной строкой в поле `api.type`:

| Значение `api.type` | Алиасы | Что запускается |
| --- | --- | --- |
| `"xray"` *(по умолчанию)* | `"grpc"`, `"xray-grpc"`, `""` | Xray gRPC API (`StatsService`, `HandlerService`, `RoutingService`) — полная совместимость с **Remnawave / Remnanode** |
| `"clash"` | `"rest"`, `"sing-box"` | Clash-совместимый HTTP/REST + WebSocket API для веб-дашбордов (**MetacubeXD**, **Yacd**) |
| `"both"` | `"all"` | Оба API одновременно (Xray gRPC + Clash REST) |

---

## Режим 1: Xray gRPC по умолчанию (Remnanode / Remnawave)

По умолчанию `api.type` равен `"xray"`, поэтому существующие конфигурации Xray-core и Remnanode работают без изменений:

```json
{
  "api": {
    "tag": "api",
    "listen": "127.0.0.1:61000",
    "type": "xray",
    "services": ["HandlerService", "StatsService", "RoutingService"]
  }
}
```

> **Безопасность:** gRPC API не имеет встроенной аутентификации. Привязка к не-loopback адресу требует явного `"allowRemote": true` (или переменной `XRUST_API_ALLOW_REMOTE=1`).

---

## Режим 2: Clash REST API для веб-дашбордов

```json
{
  "api": {
    "type": "clash",
    "clash": {
      "listen": "127.0.0.1:9090",
      "secret": "CHANGE_ME_SECRET",
      "externalUi": "/var/www/metacubexd",
      "corsAllowOrigins": ["*"]
    }
  }
}
```

## Режим 3: Оба API одновременно (`"both"`)

Удобно, когда нода управляется через Remnanode (gRPC), но локально нужен веб-дашборд для просмотра активных соединений, правил и переключения групп:

```json
{
  "api": {
    "tag": "api",
    "listen": "127.0.0.1:61000",
    "type": "both",
    "services": ["HandlerService", "StatsService"],
    "clash": {
      "listen": "127.0.0.1:9090",
      "secret": "CHANGE_ME_SECRET",
      "externalUi": "/var/www/metacubexd",
      "corsAllowOrigins": ["*"]
    }
  }
}
```

---

## Подключение MetacubeXD / Yacd

1. **Локальная раздача (`externalUi`):** скачайте статическую сборку [MetacubeXD](https://github.com/MetaCubeX/metacubexd) или [Yacd](https://github.com/haishanh/yacd) в каталог (например, `/var/www/metacubexd`), укажите его в `api.clash.externalUi` и откройте `http://127.0.0.1:9090/ui/`.
2. **Подключение из публичного UI:** откройте `https://metacubexd.pages.dev`, укажите:
   - **Backend URL:** `http://127.0.0.1:9090`
   - **Secret:** значение из `api.clash.secret`

---

## Примеры запросов (`curl`)

Задайте переменные для удобства:

```sh
API="http://127.0.0.1:9090"
AUTH="Authorization: Bearer CHANGE_ME_SECRET"
```

### Версия ядра

```sh
curl -s -H "$AUTH" "$API/version"
```

### Список прокси и `proxyGroups`

```sh
curl -s -H "$AUTH" "$API/proxies"
```

### Переключение узла в `select`-группе (`PROXY`)

```sh
curl -s -X PUT -H "$AUTH" -H "Content-Type: application/json" \
  -d '{"name":"eu-nl-1"}' \
  "$API/proxies/PROXY"
```

### Список активных правил маршрутизации

```sh
curl -s -H "$AUTH" "$API/rules"
```

### Список активных соединений

```sh
curl -s -H "$AUTH" "$API/connections"
```

### Принудительное закрытие соединения по ID (или всех соединений)

```sh
# Закрыть одно соединение
curl -s -X DELETE -H "$AUTH" "$API/connections/<CONNECTION_ID>"

# Закрыть все активные соединения
curl -s -X DELETE -H "$AUTH" "$API/connections"
```

### Проверка задержки узла

```sh
curl -s -H "$AUTH" \
  "$API/proxies/eu-nl-1/delay?url=https://www.gstatic.com/generate_204&timeout=5000"
```
