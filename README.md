# SOC MVP — классификация и приоритизация событий ИБ (UC-01)

Go-сервис: принимает события ИБ, классифицирует (Brute Force / Suspicious Login / Network Scan / Normal Activity),
считает приоритет 0–100 (Low/Medium/High/Critical), формирует объяснение (`text/template`),
хранит решения аналитика. Встроенный веб-интерфейс на `/`.

## Структура
```
soc-mvp/
├── go.mod
├── .env.example
├── db/            schema.sql (+ embed.go)       — SQL-схема events, feedback
├── web/           index.html (+ embed.go)       — интерфейс аналитика
├── cmd/server/    main.go                       — запуск
└── internal/
    ├── config/    env/.env
    ├── model/     типы данных
    ├── ctxstore/  окно счётчиков и справочники (map + sync.Mutex), интерфейс Source
    ├── engine/    классификация (softmax по признакам) и приоритет (вклады факторов)
    ├── explain/   шаблон объяснения
    ├── store/     интерфейс, память, pg/ (PostgreSQL, pgx/v5)
    └── api/       HTTP-хендлеры и конвейер обработки
```

## Запуск
Нужен Go 1.24+.

**Без БД (память):**
```bash
go mod tidy          # один раз, скачает pgx
go run ./cmd/server  # http://localhost:8080
```

**С PostgreSQL:**
```bash
docker run -d --name socpg -e POSTGRES_USER=soc -e POSTGRES_PASSWORD=soc -e POSTGRES_DB=soc -p 5432:5432 postgres:16
cp .env.example .env     # DATABASE_URL уже указывает на этот контейнер
go run ./cmd/server
```
Схема применяется автоматически при старте; вручную: `psql "$DATABASE_URL" -f db/schema.sql`.
Если `DATABASE_URL` пуст или БД недоступна (и `DB_FALLBACK_MEMORY=true`) — работа в памяти.

Переменные: см. `.env.example` (`CONF_THRESHOLD`, `WINDOW_MINUTES`, `CRITICAL_ACCOUNTS`, `BAD_IPS`, `KNOWN_LOGINS`, `EXPLAIN_TEMPLATE_FILE`).

## Проверка (curl)
```bash
# Brute Force на admin -> Critical
curl -s -X POST localhost:8080/events -d '{"type":"login_failed","username":"admin","src_ip":"203.0.113.50","failed_count":15}'

# Спорный сигнал (A1) -> needs_review=true
curl -s -X POST localhost:8080/events -d '{"type":"login_failed","username":"bob","src_ip":"198.51.100.77","failed_count":5}'

# Справочники недоступны (A4)
curl -s -X POST localhost:8080/events -d '{"type":"login_failed","username":"x","src_ip":"1.2.3.4","failed_count":10,"simulate_context_down":true}'

# Список с фильтрами
curl -s 'localhost:8080/events?priority=Critical'
curl -s 'localhost:8080/events?needs_review=true&status=new'

# Решение аналитика (A3): confirm | false_positive | change | incident | block | recheck
curl -s -X POST localhost:8080/events/1/feedback -d '{"action":"change","new_class":"Suspicious Login","new_level":"High","comment":"известный пентест"}'
```

## Как считается
- **Признаки:** число неудачных входов за окно (макс. по IP, по учётке, значение SIEM), порты, критичность учётки, репутация IP, известный IP, нерабочее время.
- **Класс:** сырые оценки классов → softmax → уверенность = вероятность лучшего класса. `< 0.7` → «Требует ручной проверки» (A1).
- **Приоритет:** вклады факторов (тип угрозы 40, критичность 25, репутация 15, интенсивность 15, уверенность 5, плюс правила +15/+10/−8), итог ограничен 0–100. Уровни: <25 Low, <50 Medium, <75 High, ≥75 Critical.
- **A4:** при недоступном контексте подставляются значения по умолчанию, в объяснении есть пометка.
- **A3:** правки пишутся в `feedback` и в поля `final_class/final_level`.
- Не реализовано (расширения диплома): A2 группировка штормов, переобучение по feedback.

## Тесты
```bash
go test ./...
```
Тесты `engine` и `api` проходят без БД (хранилище в памяти).
