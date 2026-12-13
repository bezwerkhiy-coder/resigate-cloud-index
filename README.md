# Бесплатный облачный индекс ResiGate на GitHub Actions

Workflow [update-index.yml](../.github/workflows/update-index.yml) каждые 30 минут автоматически:
1. Собирает и живьём пробивает резидентные узлы VPNGate (до 100 шт.) + проверяет публичные VLESS / Hysteria2 узлы (до 25 шт.) через `core/cmd/indexgen`.
2. Подписывает компактный `index_v1.json.gz` (~20–35 КБ) ключом Ed25519.
3. Публикует свежий файл в отдельную orphan-ветку `index-data` (без раздувания истории `main`).

## Запуск за 3 шага

1. **Сгенерируйте постоянную пару ключей Ed25519 локально:**
   ```powershell
   cd core
   go run ./cmd/indexgen -gen-key
   ```
   Вы получите `PUBLIC_HEX` (64 hex-символа) и `PRIVATE_HEX` (128 hex-символов).

2. **Добавьте секрет в GitHub-репозитории:**
   `Settings → Secrets and variables → Actions → New repository secret`:
   - Name: `RESIGATE_INDEX_PRIVKEY`
   - Value: ваш `PRIVATE_HEX`

   И пропишите свой `PUBLIC_HEX` в `core/internal/catalog/cloud_index.go` (`DefaultIndexPublicKeyHex`) или в поле `indexPublicKeyHex` конфига.

3. **Подключите URL индекса в ResiGate:**
   После первого запуска Actions (`Actions → Update ResiGate Signed Cloud Index → Run workflow`) файл будет доступен бесплатно и без серверов по двум зеркалам:
   - `https://cdn.jsdelivr.net/gh/<USER>/<REPO>@index-data/index_v1.json.gz`
   - `https://raw.githubusercontent.com/<USER>/<REPO>/index-data/index_v1.json.gz`
