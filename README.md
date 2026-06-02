# wg-client

CLI для управления пирами (клиентами) WireGuard на сервере Ubuntu 24.04.

Скрипт управляет только пирами и клиентскими конфигами — настройку сервера и глобальную маршрутизацию он не трогает.

## Требования

- Ubuntu 24.04, Bash 5+
- Root-доступ для большинства команд
- Установленные пакеты:

```bash
apt-get install wireguard-tools jq qrencode
```

Команды `wg`, `wg-quick`, `ip`, `awk`, `sed`, `grep` должны быть доступны в `PATH`.

## Установка

```bash
curl -O https://raw.githubusercontent.com/baspr01/wg-client/main/wg-client.sh
chmod +x wg-client.sh
sudo mv wg-client.sh /usr/local/bin/wg-client
```

Или клонировать репозиторий:

```bash
git clone https://github.com/baspr01/wg-client.git
sudo ln -s "$PWD/wg-client/wg-client.sh" /usr/local/bin/wg-client
```

## Структура файлов

Скрипт хранит данные клиентов в `/etc/wireguard/clients/<интерфейс>/<имя_клиента>/`:

```
/etc/wireguard/
├── wg0.conf                        # серверный конфиг (управляется вручную)
└── clients/
    └── wg0/
        └── alice/
            ├── private.key         # приватный ключ клиента (600)
            ├── public.key          # публичный ключ клиента
            ├── psk.key             # preshared key (600)
            ├── client.conf         # готовый конфиг для импорта на устройство
            └── meta.json           # метаданные: IP, статус, дата создания
```

### Опциональные комментарии в серверном конфиге

Скрипт читает из `wg0.conf` следующие комментарии для генерации клиентских конфигов:

```ini
# Endpoint = vpn.example.com   # публичный адрес/домен сервера
# DNS = 1.1.1.1, 8.8.8.8      # DNS для клиентов
```

Если комментарии отсутствуют — `Endpoint` берётся из `hostname -f`, DNS по умолчанию `1.1.1.1, 2606:4700:4700::1111`.

## Команды

### Список клиентов

```bash
wg-client list [интерфейс]
```

Выводит всех клиентов по всем интерфейсам или только по указанному. Показывает IPv4, IPv6, статус и дату создания.

### Добавить клиента

```bash
sudo wg-client add <интерфейс> <имя>
```

- Генерирует пару ключей и PSK
- Автоматически выделяет свободные IPv4 и IPv6 из подсети сервера
- Добавляет `[Peer]` блок в серверный конфиг
- Применяет пира к живому интерфейсу через `wg set`
- Создаёт готовый `client.conf`

Имя клиента: буквы, цифры, `.`, `_`, `-`, максимум 64 символа.

```bash
sudo wg-client add wg0 alice
```

### Удалить клиента

```bash
sudo wg-client remove <интерфейс> <имя>
```

Запрашивает подтверждение, затем удаляет пира с живого интерфейса, из серверного конфига и удаляет директорию клиента.

```bash
sudo wg-client remove wg0 alice
```

### Отключить клиента

```bash
sudo wg-client disable <интерфейс> <имя>
```

Убирает пира с живого интерфейса без удаления ключей и конфига. Клиент перестаёт подключаться, но его данные сохраняются.

```bash
sudo wg-client disable wg0 alice
```

### Включить клиента

```bash
sudo wg-client enable <интерфейс> <имя>
```

Повторно применяет пира к живому интерфейсу.

```bash
sudo wg-client enable wg0 alice
```

### QR-код

```bash
wg-client qr <интерфейс> <имя> [файл.png]
```

Выводит QR-код конфига в терминал (для сканирования мобильным приложением WireGuard). Опционально сохраняет PNG.

```bash
wg-client qr wg0 alice
wg-client qr wg0 alice /tmp/alice.png
```

### Показать конфиг клиента

```bash
wg-client config <интерфейс> <имя>
```

Выводит содержимое `client.conf` в stdout — удобно для передачи по SSH или копирования.

```bash
wg-client config wg0 alice
```

### Перегенерировать конфиг/ключи

```bash
sudo wg-client regenerate <интерфейс> <имя>
```

Генерирует новую пару ключей и PSK для существующего клиента, сохраняя его IP-адреса. Обновляет серверный конфиг и живой интерфейс.

```bash
sudo wg-client regenerate wg0 alice
```

## Примеры

```bash
# Посмотреть всех клиентов
wg-client list

# Добавить клиента на интерфейс wg0
sudo wg-client add wg0 phone-work

# Показать QR для импорта в приложение
wg-client qr wg0 phone-work

# Временно отключить клиента
sudo wg-client disable wg0 phone-work

# Снова включить
sudo wg-client enable wg0 phone-work

# Удалить клиента
sudo wg-client remove wg0 phone-work
```
