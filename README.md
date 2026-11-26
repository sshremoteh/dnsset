# dnsset

Удобная TUI и CLI утилита для управления DNS-серверами, `resolv.conf` и `/etc/hosts` в **Linux** и **Termux** без внешних зависимостей (чистый Python stdlib + `curses`).

## Установка

### Быстрая установка в 1 команду (Linux и Termux)

```bash
curl -fsSL https://raw.githubusercontent.com/sshremoteh/dnsset/main/install.sh | bash
```

### Установка из репозитория

```bash
git clone https://github.com/sshremoteh/dnsset.git
cd dnsset
./install.sh
```

### Удаление

```bash
curl -fsSL https://raw.githubusercontent.com/sshremoteh/dnsset/main/install.sh | bash -s -- --uninstall
```

## Возможности

- **Удобный адаптивный TUI** — работает на узких экранах смартфонов в Termux и в обычном терминале Linux (управление стрелками или цифрами `1–8`).
- **Добавление своих DNS-серверов** — пошаговый мастер, редактирование и удаление пользовательских профилей (`[Свой]`).
- **Встроенные пресеты** — Cloudflare, Cloudflare Malware Block, Google, Quad9, AdGuard, AdGuard Family, Mullvad, Cisco OpenDNS, Yandex.
- **Тест скорости (Benchmark)** — параллельный замер задержки (UDP RTT в мс) без сторонних библиотек.
- **DNS Lookup** — проверка резолвинга (`A`, `AAAA`, `MX`, `TXT`, `NS`, `CNAME`) через системный или любой выбранный сервер.
- **Редактор `/etc/hosts`** — включение/отключение (`Space`), добавление и удаление записей.
- **Автоопределение среды и бэкапы** — поддерживает системный `/etc/resolv.conf` и Termux `$PREFIX/etc/resolv.conf`, автоматически сохраняет резервную копию оригинала.

## CLI-команды

```bash
dnsset                              # Запуск TUI
dnsset --status                     # Текущие DNS-серверы
dnsset --bench                      # Бенчмарк серверов
dnsset --set cloudflare             # Применить профиль
dnsset --set 1.1.1.1,8.8.8.8        # Применить произвольные IP
dnsset --add MyDNS 1.1.1.1,1.0.0.1  # Добавить свой профиль
dnsset --restore                    # Восстановить оригинальный resolv.conf
```
