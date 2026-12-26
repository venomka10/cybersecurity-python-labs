# Лабораторна робота №3. Web API на FastAPI + SQLite (варіант 15)

## Предметна область
**Реєстр ризиків налаштування робочих станцій** — сервіс обліку знахідок аудиту налаштувань робочих станцій.

* **Категорії (`categories`):** `updates`, `permissions`, `protection`
* **Записи (`records`):** навчальна вибірка з 8 записів (`V15-01` – `V15-08`)
* **Шкала оцінки ризику (`value`):** `0.0–10.0` (одиниця: `score`, поріг ризику: `8.0`)
* **Статуси (`status`):** `new`, `in_progress`, `done`

## Стек технологій
* Python 3
* FastAPI, Uvicorn, Pydantic
* SQLite3 (`lab3.sqlite3`, виключено з Git через `.gitignore`)
* Ruff (лінтер і форматування коду)

## Структура каталогу
* `config.py` — конфігурація варіанта (діапазони значень, одиниця, поріг, дозволені статуси)
* `schema.sql` — SQL-схема таблиць `categories` та `records` із зовнішніми ключами й обмеженнями
* `database.py` — підключення до SQLite3 та ініціалізація схеми
* `data/seed.json` — початкові дані (3 категорії та 8 записів)
* `seed.py` — валідація й одноразове заповнення бази в транзакції
* `repository.py` — шар доступу до даних (параметризовані SQL-запити, транзакції)
* `schemas.py` — Pydantic-моделі запитів і відповідей
* `routers/categories.py` — ендпоїнти `/categories`
* `routers/records.py` — ендпоїнти `/records` та пакетний `/records/bulk`
* `main.py` — точка входу FastAPI-додатку (`/ping`, `/student`)

## Запуск

1. Ініціалізувати та заповнити базу даних:
   ```powershell
   python -m labs.lab03.seed
   ```

2. Запустити сервер:
   ```powershell
   uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
   ```

3. Відкрити інтерактивну документацію Swagger UI:
   ```
   [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
   ```

## Основні ендпоїнти
* `GET /ping` — перевірка працездатності сервісу
* `GET /student` — інформація про студента і номер варіанта
* `GET /categories`, `POST /categories`, `DELETE /categories/{category_id}` — керування категоріями
* `GET /records` — список записів із фільтрами (`category_id`, `status`, `min_value`, `q`, `limit`, `offset`)
* `GET /records/{record_id}` — отримання одного запису
* `POST /records`, `PUT /records/{record_id}`, `DELETE /records/{record_id}` — CRUD-операції із записами
* `POST /records/bulk` — пакетне додавання записів в одній транзакції (відкат із кодом `409` у разі конфлікту)

## Перевірка стилю коду
```powershell
ruff check labs/lab03
ruff format --check labs/lab03
```