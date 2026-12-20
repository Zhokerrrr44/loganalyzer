# Log Analyzer — аналізатор логів вебсервера

Курсовий проєкт з дисципліни «Python-програмування».
Виконав: Ніколенко Є.О., група КН-4.01. Керівник: Северин М.В.

Сервіс приймає файли журналів `access.log` у комбінованому форматі (Nginx/Apache),
розбирає їх порядково без завантаження в пам'ять, зберігає запити в PostgreSQL,
застосовує правила виявлення аномалій (сплески 5xx/4xx, сплеск запитів з однієї IP,
повільні відповіді) та веде журнал інцидентів зі статусами «відкритий/закритий».

[![CI](https://github.com/Zhokerrrr44/loganalyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/Zhokerrrr44/loganalyzer/actions/workflows/ci.yml)

**Робоча версія:** <https://loganalyzer-1dok.onrender.com>
(безкоштовний тариф Render: після простою перше відкриття триває до хвилини)
**Документація API:** [Swagger UI](https://loganalyzer-1dok.onrender.com/docs),
[ReDoc](https://loganalyzer-1dok.onrender.com/redoc), специфікація —
[openapi.json](https://loganalyzer-1dok.onrender.com/openapi.json)
**Репозиторій:** <https://github.com/Zhokerrrr44/loganalyzer>
**Демо-вхід:** `demo@example.com` / `demo12345` (звичайний користувач із даними seed)

## Можливості

- завантаження файлу через API (`POST /api/v1/logfiles`) або CLI (`ingest`, `fetch`, `watch`);
- підтримка `.gz`, биті рядки пропускаються й підраховуються;
- ідемпотентність за SHA-256: повторне завантаження/аналіз не створює дублів;
- перегляд запитів з серверною фільтрацією (код, клас коду, префікс шляху, IP, період) і пагінацією;
- правила виявлення з тегами (зв'язок «багато-до-багатьох»), один інцидент на вікно часу;
- закриття інциденту з причиною й часом (ідемпотентно, безпечно за паралельних запитів);
- аналітика: розподіл кодів станів, топ шляхів за кількістю/середньою тривалістю,
  навантаження по хвилинах із піком, звіт за файлом;
- ролі: користувач (власні файли й правила), адміністратор (усі файли, довідник тегів).

## Стек

Python 3.12+ (CI: 3.12 і 3.13) · FastAPI · Pydantic 2 · SQLAlchemy 2.0 · Alembic · PostgreSQL 16 ·
httpx (async) · Typer · pytest + pytest-cov + respx · ruff · mypy (strict) ·
Docker Compose · GitHub Actions · Caddy (HTTPS)

## Швидкий старт (Docker)

```bash
cp .env.example .env          # задайте POSTGRES_PASSWORD, JWT_SECRET, SEED_ADMIN_PASSWORD
docker compose up -d --build  # db -> міграції + seed (200 тис. рядків) -> API
open http://localhost:8000/docs
```

Демо-користувач після seed: `demo@example.com` / `demo12345`.

## Локальний запуск без Docker

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
export DATABASE_URL=sqlite:///./loganalyzer.db     # або postgresql+psycopg://...
loganalyzer db upgrade && loganalyzer seed          # база з нуля однією командою
loganalyzer serve                                   # http://127.0.0.1:8000/docs
```

## CLI

| Команда | Призначення |
|---|---|
| `loganalyzer db upgrade` / `db downgrade REV` | міграції схеми |
| `loganalyzer seed [--lines N]` | користувачі, теги, правила, згенерований журнал |
| `loganalyzer ingest PATH...` | імпорт файлів або каталогу |
| `loganalyzer fetch URL...` | паралельне завантаження за URL (таймаут, повтори) |
| `loganalyzer watch DIR` | збір за розкладом: нові ротовані журнали з каталогу |
| `loganalyzer analyze ID` | повторне застосування правил (ідемпотентно) |
| `loganalyzer report ID [--json]` | звіт за файлом |
| `loganalyzer generate-log OUT` | синтетичний access.log |
| `loganalyzer serve` | HTTP-сервер |

## Основні методи API

| Метод | Шлях | Коди |
|---|---|---|
| POST | `/api/v1/logfiles` (multipart `file`) | 201, 200 (дубль), 401, 413, 422 |
| GET | `/api/v1/requests?status=&path=&ip=&from=&to=&page=` | 200, 401, 404, 422 |
| POST | `/api/v1/rules` `{name, condition, window, tags}` | 201, 200 (повтор), 401, 409, 422 |
| POST | `/api/v1/incidents/{id}/close` `{reason}` | 200, 401, 404, 409, 422 |
| GET | `/api/v1/stats/status-codes?logfile_id=` | 200, 401, 404, 422 |
| GET | `/healthz` | 200, 503 |

Повний перелік — у Swagger UI. Помилки — `application/problem+json` (RFC 9457).

## Якість

```bash
make lint   # ruff check + ruff format --check + mypy --strict
make test   # pytest (SQLite); DATABASE_URL_TEST=postgresql+psycopg://... pytest — на PostgreSQL
make cov    # звіт покриття (поріг 70 %, фактично ≈98 %)
```

## Розгортання

- **Render:** підключіть репозиторій, Render прочитає `render.yaml` (вебсервіс з Dockerfile +
  PostgreSQL); HTTPS для `*.onrender.com` видається автоматично. Адресу бази виду
  `postgres://…` застосунок сам переводить на драйвер psycopg 3. Демо-дані створюються під
  час першого старту (`SEED_ON_START=1`, `loganalyzer seed --if-empty`), тож консоль не потрібна.
- **Власний сервер:** `DOMAIN=logs.example.com docker compose --profile prod up -d` —
  Caddy отримає сертифікат Let's Encrypt.

Резервне копіювання: `./scripts/backup.sh` → `backups/*.dump`; відновлення:
`./scripts/restore.sh backups/<файл>.dump`.

## Структура

```
src/loganalyzer/
  domain/     моделі, інваріанти, парсер, детектор вікон (без залежностей)
  services/   сценарії, протоколи-порти, схеми валідації, безпека
  sources/    файлове сховище, HTTP-завантажувач
  storage/    ORM, репозиторії, Unit of Work, міграції Alembic
  api/        FastAPI: маршрути, помилки, middleware
  cli.py      Typer CLI;  bootstrap.py — точка збирання залежностей
tests/        unit / integration / e2e
docs/adr/     архітектурні рішення;  docs/perf/ — результати вимірювань
scripts/      бенчмарки, EXPLAIN, резервне копіювання
```

## Використання ШІ

Під час роботи використовувався інструмент ШІ Claude (Anthropic): для генерації чернеток
коду, тестів і документації, порівняння підходів і пояснення помилок. Усі фрагменти
перевірені, протестовані й пояснюються автором.
