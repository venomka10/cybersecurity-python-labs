"""Початкове заповнення бази даних SQLite з файлу data/seed.json."""

from __future__ import annotations

import json
import math
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from labs.lab03.config import ALLOWED_STATUSES, MAX_VALUE, MIN_VALUE
from labs.lab03.database import BASE_DIR, get_connection, initialize_database

SEED_PATH: Path = BASE_DIR / "data" / "seed.json"


def _validate_seed_data(data: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Перевірити структуру та значення початкового JSON-набору."""
    if not isinstance(data, dict):
        raise TypeError("Корінь seed.json має бути JSON-об'єктом.")

    categories = data.get("categories")
    records = data.get("records")

    if not isinstance(categories, list) or len(categories) != 3:
        raise ValueError("Поле 'categories' має містити список рівно з 3 категорій.")
    if not isinstance(records, list) or len(records) != 8:
        raise ValueError("Поле 'records' має містити список рівно з 8 записів.")

    category_ids: set[int] = set()
    category_names: set[str] = set()

    for item in categories:
        if not isinstance(item, dict):
            raise TypeError("Кожна категорія має бути об'єктом.")
        cat_id = item.get("id")
        name = item.get("name")
        if type(cat_id) is not int or cat_id <= 0:
            raise ValueError(f"Некоректний id категорії: {cat_id!r}.")
        if not isinstance(name, str) or not (2 <= len(name.strip()) <= 40):
            raise ValueError(f"Некоректна назва категорії: {name!r}.")
        if cat_id in category_ids or name.strip() in category_names:
            raise ValueError("У seed.json є дублікати категорій.")
        category_ids.add(cat_id)
        category_names.add(name.strip())

    record_codes: set[str] = set()
    for item in records:
        if not isinstance(item, dict):
            raise TypeError("Кожен запис має бути об'єктом.")
        code = item.get("code")
        title = item.get("title")
        cat_id = item.get("category_id")
        value = item.get("value")
        status = item.get("status")

        if not isinstance(code, str) or not (3 <= len(code.strip()) <= 40):
            raise ValueError(f"Некоректний code запису: {code!r}.")
        if code.strip() in record_codes:
            raise ValueError(f"Дублікат code у seed.json: {code!r}.")
        if not isinstance(title, str) or not (3 <= len(title.strip()) <= 120):
            raise ValueError(f"Некоректний title запису: {title!r}.")
        if type(cat_id) is not int or cat_id not in category_ids:
            raise ValueError(f"Невідома категорія category_id={cat_id!r} у {code!r}.")
        if type(value) not in (int, float) or not math.isfinite(float(value)):
            raise ValueError(f"Некоректне value={value!r} у записі {code!r}.")
        if not (MIN_VALUE <= float(value) <= MAX_VALUE):
            raise ValueError(
                f"Значення value={value} поза діапазоном "
                f"[{MIN_VALUE}, {MAX_VALUE}] у {code!r}."
            )
        if status not in ALLOWED_STATUSES:
            raise ValueError(f"Недозволений status={status!r} у записі {code!r}.")
        record_codes.add(code.strip())

    return categories, records


def seed_database() -> None:
    """Заповнити порожню базу навчальними даними в одній транзакції."""
    initialize_database()

    if not SEED_PATH.exists():
        print(f"Помилка: файл {SEED_PATH.name} не знайдено.")
        return

    try:
        raw_data = json.loads(SEED_PATH.read_text(encoding="utf-8"))
        categories, records = _validate_seed_data(raw_data)
    except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
        print(f"Помилка перевірки початкових даних: {exc}")
        return

    with closing(get_connection()) as connection:
        cat_count = connection.execute("SELECT COUNT(*) FROM categories").fetchone()[0]
        rec_count = connection.execute("SELECT COUNT(*) FROM records").fetchone()[0]

        if cat_count > 0 or rec_count > 0:
            print(
                "База вже містить дані "
                f"({cat_count} категорій, {rec_count} записів). "
                "Повторне заповнення пропущено без змін."
            )
            return

        try:
            with connection:
                connection.executemany(
                    "INSERT INTO categories (id, name) VALUES (?, ?)",
                    [(c["id"], c["name"].strip()) for c in categories],
                )
                connection.executemany(
                    """
                    INSERT INTO records (code, title, category_id, value, status)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            r["code"].strip(),
                            r["title"].strip(),
                            r["category_id"],
                            float(r["value"]),
                            r["status"],
                        )
                        for r in records
                    ],
                )
        except sqlite3.IntegrityError as exc:
            print(f"Помилка цілісності даних. Усі зміни скасовано: {exc}")
            return
        except sqlite3.Error as exc:
            print(f"Помилка роботи з базою даних. Усі зміни скасовано: {exc}")
            return

    print(
        f"Базу успішно заповнено: додано {len(categories)} категорії "
        f"та {len(records)} записів."
    )


if __name__ == "__main__":
    seed_database()
