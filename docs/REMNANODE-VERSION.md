# Имя релиза XRUST в RemnaNode 3.4.6

Одной заменой баннера XRUST это не исправить. `readCoreVersion()` в `remnawave/node` 3.4.6 прогоняет первую строку через `semver.coerce(..., {includePrerelease:true})`. Строка `xrust-v45` не SemVer. Менять совместимую версию Xray в CLI не нужно.

Для собственного образа RemnaNode примените [патч](../deploy/remnanode-3.4.6-xrust-version.patch) **к исходникам ноды**, до сборки образа. Патч распознаёт только `XRUST Core X.Y.Z-xrust.vN (build vN)` или `XRUST Core xrust-vN (build vN)` с тем же тегом в обоих местах. Для stock Xray и сборок между тегами остаётся штатный результат парсера. Метка не заменяет проверку подписи обновления. Патч не устанавливается на рабочую ноду из XRUST автоматически.

Проверка из корня XRUST, Node.js 24, в отдельном каталоге:

```sh
repo=$PWD
git clone --branch 3.4.6 --depth 1 https://github.com/remnawave/node.git node-test
cd node-test
test "$(git rev-parse HEAD)" = 52d0f1c00c23bf99912687cb3b75faffb2d3bffb
git apply --check "$repo/deploy/remnanode-3.4.6-xrust-version.patch"
git apply "$repo/deploy/remnanode-3.4.6-xrust-version.patch"
npm ci --ignore-scripts
node "$repo/tests/remnanode-version.cjs" /path/to/xrust-v45 /path/to/xrust-v46 /path/to/xray-go
```

Используйте доверенные исполняемые файлы. Тест вызывает настоящий `readCoreVersion`, `XrayProcessService.getCoreVersion`, обновление кеша `XrayService` и проверяет `getNodeHealthCheck().response.xrayVersion` и `getXrayInfo().version`: `xrust-v45 → xrust-v46 → xrust-v45 → <SemVer Xray>`. Не подменяет сетевой тест панели. Версия обновляется при запуске/перезапуске ядра через ноду, не при простом копировании файла.

Для проверки HTTP API в изолированном Docker-стенде задайте `XRUST_NODE_IMAGE` (образ с патчем) и `XRUST_EXPECT_CORE_VERSION=xrust-v45` для `prototype/test_remnawave.py` с соответствующим бинарником. Проверяются ответ запуска и `GET xray/healthcheck`. На неизменённом официальном образе ожидайте старое имя с SemVer. Для других версий ноды сначала сверьте код парсера и API.
