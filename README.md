# MANIFEST Threat Monitor

Python-инструмент для автоматизированного мониторинга угроз и реагирования на них. Собирает данные из логов Suricata (EVE JSON) и двух API — VirusTotal и Vulners — находит подозрительные IP-адреса и опасные уязвимости, коррелирует источники, оценивает риск и реагирует: имитация блокировки IP, уведомление в Telegram (@ManifestHSE_Bot) или запись в журнал инцидентов. Результат сохраняется в отчёт JSON/CSV/HTML с PNG-графиками.

> Выполнены все пункты базового задания и оба блока задания повышенной сложности (A и B).

## Как работает инструмент

Команда `python threat_monitor.py` проходит через четыре этапа:

### Этап 1. Сбор данных

- **Логи Suricata** (EVE JSON) — оповещения, DNS, flow, HTTP, SSH-баннеры;
- **VirusTotal API v3** — репутация IP (антивирусы, страна, владелец);
- **Vulners API** — CVSS и описание CVE, уязвимости версий ПО из баннеров.

### Этап 2. Анализ (pandas)

IP считается подозрительным при ≥3 оповещениях, ≥20 DNS-запросов, ≥10 портов или попытке эксплуатации CVE. Уязвимость опасна при CVSS ≥ 7.0. Для каждой угрозы вычисляется риск 0–100 с уровнем: low, medium, high, critical.

### Этап 3. Реагирование

| Уровень | Риск | Реакция |
|---|---|---|
| critical | ≥ 70 | имитация блокировки IP, уведомление в Telegram, журнал |
| high | 45–70 | уведомление в Telegram, журнал |
| medium | 20–45 | предупреждение в консоли, журнал |
| low | < 20 | запись в лог инцидентов |

### Этап 4. Отчёт и графики

- `output/threat_report.json`, `.csv`, `.html` — полный отчёт;
- `output/threats_chart.png` — топ-5 IP и распределение CVSS;
- `output/risk_levels.png` — угрозы по уровню риска (блок А).

Если источник недоступен, инструмент сообщает об этом и продолжает с остальными.

## Соответствие критериям базового задания

| Критерий | Баллы | Где реализовано |
|---|---|---|
| Минимум два источника данных | 1 | Suricata + VirusTotal + Vulners |
| Скрипт запускается и выводит результаты | 2 | `python threat_monitor.py`, этапы 1–4 |
| Реагирование: сообщение или имитация блокировки | 2 | `threatmon/response.py`, Telegram уведомления |
| Отчёт в .json или .csv | 1 | `output/threat_report.json/.csv` |
| График в .png | 1 | `output/threats_chart.png`, `output/risk_levels.png` |
| Краткое описание работы | 1 | раздел «Как работает инструмент» |

Максимум по базовому заданию — **8 баллов**.

## Установка

Требуется Python 3.8+.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp config/.env.example config/.env
```

Заполните `config/.env` своими ключами (`VT_API_KEY`, `VULNERS_API_KEY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, опционально `TELEGRAM_PROXY`). Файл `.env` в `.gitignore`, в репозитории только `.env.example`. Инструмент работает и без ключей (источник пропускается с предупреждением).

## Запуск

```bash
python threat_monitor.py                       # анализ, отчёт и графики в output/
python threat_monitor.py -l log.json --cvss-threshold 8 --format csv
python threat_monitor.py --offline             # только логи, без API и Telegram
python threat_monitor.py --dry-run             # без отправки в Telegram
python threat_monitor.py --watch               # наблюдение за логом + бот
python threat_monitor.py --menu                # интерактивное меню (стрелки)
python threat_monitor.py --view-report report.json   # содержимое отчёта в консоли
python threat_monitor.py --help                # все параметры
```

### Основные параметры

| Параметр | Назначение |
|---|---|
| `-l, --log PATH` | путь к логу Suricata |
| `-o, --output DIR` | директория отчёта (по умолчанию `output/`) |
| `-f, --format {json,csv,both}` | формат отчёта |
| `-R, --view-report PATH` | просмотр отчёта в консоли |
| `--cvss-threshold X` | минимальный CVSS опасной уязвимости (0–10, по умолчанию 7.0) |
| `--no-vt`, `--no-vulners`, `--offline`, `--dry-run` | отключить источник/сеть/Telegram |
| `-w, --watch` | режим наблюдения за логом |
| `-v` / `-q` | подробный / тихий вывод |

## Интерактивное меню (`manifest.py`)

`python manifest.py` — текстовое меню с навигацией стрелками и `q` для выхода. Разделы: View threats, Reports, Actions, Help.

Опция **«12. Auto log generation: ON/OFF»** в Actions включает фоновую генерацию записей Suricata (нормальный + зловредный трафик) каждые 30 с. Состояние сохраняется в `output/auto_log_state.json`.

### Автогенерация логов (`tools/generate_suricata_logs.py`)

```bash
python tools/generate_suricata_logs.py               # 50 событий в data/sample_logs/suricata_eve.json
python tools/generate_suricata_logs.py --count 200   # 200 событий
python tools/generate_suricata_logs.py --no-append   # перезаписать файл
```

Генерируются benign-события (DNS, TLS, HTTP, flow) и malicious (эксплойты CVE, трояны, сканирование, брутфорс SSH, вредоносные DNS).

## Результаты

- `output/threat_report.json / .csv / .html` — отчёт;
- `output/blocklist.csv` — заблокированные IP (имитация);
- `logs/threat_monitor.log`, `logs/incidents.log` — журналы операций и инцидентов;
- `output/threats_chart.png`, `output/risk_levels.png` — графики;
- Бот Telegram: `output/dashboard.png`, `output/analytics.png`, `output/blocklist.png`.

## Источники данных

| Источник | Использование | Ограничения |
|---|---|---|
| Логи Suricata (EVE JSON) | оповещения, DNS, flow, HTTP, SSH | повреждённые строки пропускаются |
| VirusTotal API v3 | репутация IP | 4 запроса/мин, 500/день; кэш 24 ч |
| Vulners API | CVSS, описание CVE, уязвимости ПО | бесплатно; `audit/software` расходует кредиты (при 402 отключается) |

## Telegram-бот @ManifestHSE_Bot

1. Отправьте `/start` боту.
2. Узнайте chat_id: `https://api.telegram.org/bot<TOKEN>/getUpdates`.
3. Введите `TELEGRAM_BOT_TOKEN` и `TELEGRAM_CHAT_ID` в `config/.env`.

Команды (только в чате `TELEGRAM_CHAT_ID`):
- `/dashboard` — обзор SOC с графиками;
- `/threats` — угрозы по уровню и типу (пагинация);
- `/analytics` — состояние источников данных;
- `/reports` — скачивание отчётов;
- `/blocked` — заблокированные IP с пагинацией;
- `/settings` — уведомления по уровням (critical/high/medium/low);
- `/help` — справка.

## Задание повышенной сложности

**Оба блока выполнены: A и B.**

### Блок А. Корреляция и риск

| Атрибут | Из логов | Корреляция с | Что даёт |
|---|---|---|---|
| IP | подозрительные IP | репутация в VirusTotal | количество вредоносных движков |
| CVE | CVE из оповещений | Vulners `search/id` | CVSS и описание |
| CVE ↔ IP | кто эксплуатировал CVE | VirusTotal адресов атакующих | репутация атакующих |
| Хост + версия ПО | баннеры Server/SSH | Vulners `audit/software` | уязвимости версии ПО |

**Формула риска:**

```
risk = 100 × (0.35·C + 0.30·V + 0.20·F + 0.15·S)   (0–100)
```

| Фактор | Источник | Нормализация |
|---|---|---|
| C — CVSS | Vulners | макс. CVSS / 10 |
| V — антивирусы | VirusTotal | (malicious + 0.5·suspicious) / 5 |
| F — частота | Suricata | число событий / 20 |
| S — приоритет IDS | Suricata | (4 − приоритет) / 3 |

Пример: CVE-2021-44228 (CVSS 10.0), VT: 4 вредоносных + 2 подозрительных, 16 событий, приоритет 1 → риск 96, уровень critical.

Каждая угроза в отчёте имеет поля `risk_score`, `risk_level`, `risk_factors`, `action`, `action_details`.

### Блок Б. Надёжность и качество кода

- Ключи и настройки вне кода (`config/.env` + `config/config.json`), `.env` не в репозитории;
- Параметры CLI через argparse; неверные значения отвергаются с ошибкой;
- Обработка ошибок: повторы при недоступности API, пауза при 429, отключение источника при 401/403, работа continúa при отсутствии лога;
- Логирование: консоль INFO, `logs/threat_monitor.log` (ротация 1 МБ), `logs/incidents.log`;
- Ключи маскируются в логах (`***`);

**Тесты (pytest):**

```bash
pip install -r requirements.txt
python -m pytest          # все тесты
```

20 тестов в 10 файлах: чтение лога, анализ, формула риска, VirusTotal, Vulners, реакция, конфиг, конвейер, графика, логирование. Тесты не обращаются к сети, ответы API подставлены.

## Безопасность

- Ключи API не хранятся в коде и не попадают в репозиторий;
- Секреты маскируются в логах;
- Реальные вирусы не используются — зловредная активность имитируется;
- Блокировка IP имитируется.
