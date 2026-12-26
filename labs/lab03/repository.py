"""Шар доступу до даних SQLite з параметризованими SQL-запитами."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from typing import Any

from labs.lab03.database import get_connection


class NotFoundError(Exception):
    """Сутність із вказаним ідентифікатором не знайдено."""


class ConflictError(Exception):
    """Порушення унікальності або обмеження зовнішнього ключа."""


_RECORD_SELECT = """
    SELECT
        r.id,
        r.code,
        r.title,
        r.category_id,
        c.name AS category_name,
        r.value,
        r.status
    FROM records AS r
    JOIN categories AS c ON c.id = r.category_id
"""


def _row_to_category(row: sqlite3.Row) -> dict[str, Any]:
    return {"id": row["id"], "name": row["name"]}


def _row_to_record(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "code": row["code"],
        "title": row["title"],
        "category_id": row["category_id"],
        "category_name": row["category_name"],
        "value": row["value"],
        "status": row["status"],
    }


def list_categories() -> list[dict[str, Any]]:
    """Отримати список усіх категорій за зростанням id."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT id, name FROM categories ORDER BY id ASC"
        ).fetchall()
        return [_row_to_category(row) for row in rows]


def create_category(name: str) -> dict[str, Any]:
    """Створити нову категорію."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                cursor = connection.execute(
                    "INSERT INTO categories (name) VALUES (?)",
                    (name,),
                )
                category_id = cursor.lastrowid
        except sqlite3.IntegrityError as exc:
            raise ConflictError(f"Категорія '{name}' уже існує.") from exc

        row = connection.execute(
            "SELECT id, name FROM categories WHERE id = ?",
            (category_id,),
        ).fetchone()
        return _row_to_category(row)


def delete_category(category_id: int) -> None:
    """Видалити порожню категорію."""
    with closing(get_connection()) as connection:
        try:
            with connection:
                cursor = connection.execute(
                    "DELETE FROM categories WHERE id = ?",
                    (category_id,),
                )
                if cursor.rowcount == 0:
                    raise NotFoundError("Категорію не знайдено.")
        except sqlite3.IntegrityError as exc:
            raise ConflictError(
                "Неможливо видалити категорію, оскільки вона містить записи."
            ) from exc


def get_record_by_id(record_id: int) -> dict[str, Any]:
    """Отримати один запис за його ідентифікатором."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            f"{_RECORD_SELECT} WHERE r.id = ?",
            (record_id,),
        ).fetchone()
        if row is None:
            raise NotFoundError("Запис не знайдено.")
        return _row_to_record(row)


def list_records(
    *,
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Отримати список записів із фільтрацією та пагінацією."""
    conditions: list[str] = []
    params: list[Any] = []

    if category_id is not None:
        conditions.append("r.category_id = ?")
        params.append(category_id)
    if status is not None:
        conditions.append("r.status = ?")
        params.append(status)
    if min_value is not None:
        conditions.append("r.value >= ?")
        params.append(min_value)
    if q is not None:
        conditions.append("instr(r.title, ?) > 0")
        params.append(q)

    where_clause = f" WHERE {' AND '.join(conditions)}" if conditions else ""
    query = f"{_RECORD_SELECT}{where_clause} ORDER BY r.id ASC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(query, params).fetchall()
        return [_row_to_record(row) for row in rows]


def _ensure_category_exists(connection: sqlite3.Connection, category_id: int) -> None:
    row = connection.execute(
        "SELECT 1 FROM categories WHERE id = ?",
        (category_id,),
    ).fetchone()
    if row is None:
        raise NotFoundError(f"Категорію з id={category_id} не знайдено.")


def create_record(
    *,
    code: str,
    title: str,
    category_id: int,
    value: float,
    status: str,
) -> dict[str, Any]:
    """Додати новий запис до бази."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        _ensure_category_exists(connection, category_id)
        try:
            with connection:
                cursor = connection.execute(
                    """
                    INSERT INTO records (code, title, category_id, value, status)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (code, title, category_id, value, status),
                )
                record_id = cursor.lastrowid
        except sqlite3.IntegrityError as exc:
            raise ConflictError(f"Запис із кодом '{code}' уже існує.") from exc

        row = connection.execute(
            f"{_RECORD_SELECT} WHERE r.id = ?",
            (record_id,),
        ).fetchone()
        return _row_to_record(row)


def replace_record(
    record_id: int,
    *,
    code: str,
    title: str,
    category_id: int,
    value: float,
    status: str,
) -> dict[str, Any]:
    """Повністю оновити змінювані поля наявного запису."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        existing = connection.execute(
            "SELECT 1 FROM records WHERE id = ?",
            (record_id,),
        ).fetchone()
        if existing is None:
            raise NotFoundError("Запис не знайдено.")

        _ensure_category_exists(connection, category_id)

        try:
            with connection:
                connection.execute(
                    """
                    UPDATE records
                    SET code = ?, title = ?, category_id = ?, value = ?, status = ?
                    WHERE id = ?
                    """,
                    (code, title, category_id, value, status, record_id),
                )
        except sqlite3.IntegrityError as exc:
            raise ConflictError(f"Запис із кодом '{code}' уже існує.") from exc

        row = connection.execute(
            f"{_RECORD_SELECT} WHERE r.id = ?",
            (record_id,),
        ).fetchone()
        return _row_to_record(row)


def delete_record(record_id: int) -> None:
    """Видалити запис за його ідентифікатором."""
    with closing(get_connection()) as connection, connection:
        cursor = connection.execute(
            "DELETE FROM records WHERE id = ?",
            (record_id,),
        )
        if cursor.rowcount == 0:
            raise NotFoundError("Запис не знайдено.")


def bulk_create_records(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Пакетно додати записи в межах однієї транзакції."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        created_ids: list[int] = []
        try:
            with connection:
                for item in items:
                    _ensure_category_exists(connection, item["category_id"])
                    cursor = connection.execute(
                        """
                        INSERT INTO records (code, title, category_id, value, status)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            item["code"],
                            item["title"],
                            item["category_id"],
                            item["value"],
                            item["status"],
                        ),
                    )
                    created_ids.append(int(cursor.lastrowid))
        except sqlite3.IntegrityError as exc:
            raise ConflictError(
                "Пакет скасовано: виявлено дублікат коду або порушення обмежень."
            ) from exc

        placeholders = ", ".join("?" for _ in created_ids)
        rows = connection.execute(
            f"{_RECORD_SELECT} WHERE r.id IN ({placeholders}) ORDER BY r.id ASC",
            created_ids,
        ).fetchall()
        return [_row_to_record(row) for row in rows]
