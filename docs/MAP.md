# Карта репозитория XRUST

Рабочий код один: crate `xrust` в `prototype/` (+ общий `crates/xcommon`). Всё остальное вспомогательное.

## Что где лежит
| Путь | Что это |
| --- | --- |
| `prototype/` | Ядро (бинарник `xrust` и lib/cdylib). Свой `[workspace]`, в корне репо Cargo-воркспейса нет. |
| `prototype/src/` | Исходники ядра (см. группы ниже). |
| `prototype/proto/`, `build.rs` | gRPC-схемы API (handler/stats/router/log/reload/reflection), генерация через tonic. |
| `prototype/abi_tests/` | Go-тесты паритета с Xray-core через C ABI (`src/abi.rs`); `go.mod` закрепляет эталонную версию Xray-core. |
| `prototype/compat/` | Инвентарь совместимости (`inventory.json`) и дифференциальные фикстуры конфигов (`fixtures/`), см. [СОВМЕСТИМОСТЬ.md](СОВМЕСТИМОСТЬ.md). |
| `prototype/test_*.py` | Интеграционные тесты вне `cargo test`. В CI идут `test_interop.py` (Xray-core → XRUST, loopback) и в профиле `release` — `test_online.py`. Тест ноды требует Docker. |
| `prototype/reality-xray.patch` | Справочный патч; CI, установщик и релизная сборка его не применяют. |
| `crates/xcommon/` | Код, общий с ядром crust: IP-наборы, finalmask, VLESS Encryption, Gecko, QUIC-отпечатки. Свой `[workspace]`; копия в crust сверяется `sync.py --check`. |
| `fingerprints/` | `profiles.json` и генератор `sync_fingerprints.py` (пишет `crates/xcommon/src/quic_fingerprint.rs`). |
| `vendor/` | Патченные h2, h3, quinn, quinn-proto (`[patch.crates-io]` в `prototype/Cargo.toml`), см. `vendor/README.md`. |
| `deploy/` | systemd-юниты и патч панели Remnawave (`patch-remnawave-xrust.sh`). |
| `install.py`, `build-release.bat` | Установка на ноду Remnawave и релизная сборка. `tests/test_installer.py` тестирует установщик. |
| `licenses/reality-rs/` | Лицензии зависимости reality-rs. |
| `docs/` | Русские руководства (установка, протоколы, проверки), бенчмарки. |

`rustls`, `rustls-aws-lc-rs` и `rustls-ring` Cargo берёт из `mironPrivet/reality-rs`. Ревизия закреплена в `prototype/Cargo.toml` и `prototype/Cargo.lock`. Для сборки локальный `reality-rs/` не нужен. Он остаётся в `.gitignore`: `fingerprints/sync_fingerprints.py --check` читает из него исходники `rustls` и сверяет профили также с репозиторием crust.

## Сборка и тесты (из корня репозитория)
```sh
cargo build --manifest-path prototype/Cargo.toml --locked --release  # prototype/target/release/xrust
cargo fmt --manifest-path prototype/Cargo.toml -p xrust -- --check
cargo test --manifest-path prototype/Cargo.toml --locked --release
cargo fmt --manifest-path crates/xcommon/Cargo.toml -- --check
cargo clippy --manifest-path crates/xcommon/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path crates/xcommon/Cargo.toml
python3 -m py_compile install.py prototype/test_interop.py prototype/test_node_client.py prototype/test_remnawave.py
python3 -m unittest discover -s tests -v
```

Для `--offline` нужен заполненный кэш Cargo, включая git-зависимости. Команды для Go ABI и loopback-теста с закреплённым Xray-core: [СОВМЕСТИМОСТЬ.md](СОВМЕСТИМОСТЬ.md#команды). Полный набор проверок, включая статическую сборку musl: [rust.yml](../.github/workflows/rust.yml).

`target/` и `target-musl/` (по несколько ГБ) в git не входят; не чистить без нужды: пересборка 6+ минут.

## Модули `prototype/src` (по темам)
- Точки входа: `main.rs` (CLI), `lib.rs` (запуск, рантайм), `embed.rs` (встраивание), `abi.rs` (C ABI), `cli.rs`/`cli_api.rs`/`cli_tls.rs` (подкоманды), `api.rs` (gRPC), `reload.rs`.
- Конфиг и состояние: `config.rs`, `state.rs` (пользователи, динамические inbound), `retired.rs` (отвергаемые протоколы), `hints.rs`, `log.rs`.
- Маршрутизация: `routing.rs`, `go_router.rs`, `domain_trie.rs`, `geodata.rs`, `balancer.rs`, `sniff.rs`, `tblocker.rs`.
- DNS и сеть: `dns.rs`, `fakedns.rs`, `net_monitor.rs`, `tun.rs`, `dokodemo.rs`.
- Конвейер и выходы: `inbound_pipeline.rs`, `client.rs`, `egress.rs` (outbound, отпечатки ClientHello), `backend.rs`, `fallback*.rs`, `proxy_protocol.rs`, `reverse.rs`.
- VLESS/Vision/mux: `vless.rs`, `vless_enc.rs`, `vision.rs`, `mux.rs`, `smux/`, `address.rs`.
- REALITY/TLS: `mimic.rs`, `tls_stream.rs`, `cert_reload.rs`.
- Транспорты: `ws.rs`, `grpc.rs`, `httpupgrade.rs`, `xhttp*.rs`, `transport.rs` (клиентская сторона WS/gRPC/XHTTP), `bdp.rs`, `half_close.rs`, `splice.rs`.
- Hysteria 2 / QUIC: `hysteria.rs`, `hysteria_out.rs`, `quic.rs`, `bbr.rs`, `masquerade.rs`.
- Shadowsocks: `shadowsocks.rs`, `ss2022.rs`. WireGuard: `wireguard/` (noise, стек smoltcp).
- UDP и маскировка: `udp.rs`, `udpmask.rs`, `finalmask/`, `shaper.rs` (лимит скорости).
- Метрики и события: `metrics.rs`, `webhook.rs`.
- Тесты внутри `src/`: `*_tests.rs`, `wireguard/tests.rs`; `compat_tests.rs` — фикстуры совместимости с Xray-core.

## Что убрано из репозитория и почему
Всё доступно в git-истории (до чистки: коммит `5e61abb`).
- `src/`, корневые `Cargo.toml`/`Cargo.lock`, `crates/rr-{crypto,linux,session}`: прежнее ядро xrust 2.4.1; бинарник его не использует.
- `tools/` (`cargo dev`), `fuzz/`, `benches/`, `benchmarks/`, `tests/*.rs`, `examples/`, `deny.toml`, `.config/`, `.cargo/`: инструменты и проверки только того ядра.
- `docs/en/`, `docs/adr/`, `docs/zh-CN/`: документация того ядра (adr и zh-CN убраны владельцем).
- Устаревшие ссылки на `cargo dev`, `docs/en`, ADR в `AGENTS.md` относятся к нему.
