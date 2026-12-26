"""Маршрути для роботи із записами аудиту."""

from __future__ import annotations

import logging
import sqlite3
from typing import Annotated

from fastapi import APIRouter, Body, HTTPException, Path, Query, Response, status

from labs.lab03 import repository
from labs.lab03.config import MAX_VALUE, MIN_VALUE
from labs.lab03.schemas import RecordCreate, RecordRead, RecordReplace, RecordStatus

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/records", tags=["records"])


@router.get(
    "",
    response_model=list[RecordRead],
    summary="Отримати список записів із фільтрами",
)
def list_records(
    category_id: int | None = Query(
        default=None, gt=0, description="Фільтр за id категорії"
    ),
    record_status: Annotated[
        RecordStatus | None,
        Query(alias="status", description="Фільтр за статусом"),
    ] = None,
    min_value: float | None = Query(
        default=None,
        ge=MIN_VALUE,
        le=MAX_VALUE,
        allow_inf_nan=False,
        description="Мінімальна оцінка ризику",
    ),
    q: str | None = Query(
        default=None,
        min_length=1,
        max_length=120,
        description="Буквальний підрядок у title (з урахуванням регістру)",
    ),
    limit: int = Query(
        default=20, ge=1, le=100, description="Максимальна кількість записів"
    ),
    offset: int = Query(default=0, ge=0, description="Кількість пропущених записів"),
) -> list[dict]:
    """Повернути записи з фільтрацією та пагінацією."""
    try:
        return repository.list_records(
            category_id=category_id,
            status=record_status,
            min_value=min_value,
            q=q,
            limit=limit,
            offset=offset,
        )
    except sqlite3.Error as exc:
        logger.exception("Помилка БД під час отримання списку записів")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка сервера під час роботи з базою даних.",
        ) from exc


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=status.HTTP_201_CREATED,
    summary="Пакетне створення записів в одній транзакції",
    responses={
        404: {"description": "Вказано неіснуючу категорію"},
        409: {"description": "Дублікат коду або порушення обмежень"},
    },
)
def bulk_create_records(
    payload: Annotated[list[RecordCreate], Body(min_length=1, max_length=100)],
) -> list[dict]:
    """Атомарно додати від 1 до 100 записів."""
    try:
        return repository.bulk_create_records([item.model_dump() for item in payload])
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except repository.ConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except sqlite3.Error as exc:
        logger.exception("Помилка БД під час пакетного створення записів")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка сервера під час роботи з базою даних.",
        ) from exc


@router.get(
    "/{record_id}",
    response_model=RecordRead,
    summary="Отримати запис за id",
    responses={404: {"description": "Запис не знайдено"}},
)
def get_record(
    record_id: int = Path(gt=0, description="Ідентифікатор запису"),
) -> dict:
    """Повернути один запис за його ідентифікатором."""
    try:
        return repository.get_record_by_id(record_id)
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except sqlite3.Error as exc:
        logger.exception("Помилка БД під час отримання запису")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка сервера під час роботи з базою даних.",
        ) from exc


@router.post(
    "",
    response_model=RecordRead,
    status_code=status.HTTP_201_CREATED,
    summary="Створити запис",
    responses={
        404: {"description": "Категорію не знайдено"},
        409: {"description": "Запис із таким code вже існує"},
    },
)
def create_record(payload: RecordCreate) -> dict:
    """Створити новий запис аудиту."""
    try:
        return repository.create_record(**payload.model_dump())
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except repository.ConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except sqlite3.Error as exc:
        logger.exception("Помилка БД під час створення запису")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка сервера під час роботи з базою даних.",
        ) from exc


@router.put(
    "/{record_id}",
    response_model=RecordRead,
    summary="Повністю оновити запис",
    responses={
        404: {"description": "Запис або категорію не знайдено"},
        409: {"description": "Запис із таким code вже існує"},
    },
)
def replace_record(
    payload: RecordReplace,
    record_id: int = Path(gt=0, description="Ідентифікатор запису"),
) -> dict:
    """Повністю замінити змінювані поля запису."""
    try:
        return repository.replace_record(record_id, **payload.model_dump())
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except repository.ConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except sqlite3.Error as exc:
        logger.exception("Помилка БД під час оновлення запису")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка сервера під час роботи з базою даних.",
        ) from exc


@router.delete(
    "/{record_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Видалити запис",
    responses={404: {"description": "Запис не знайдено"}},
)
def delete_record(
    record_id: int = Path(gt=0, description="Ідентифікатор запису"),
) -> Response:
    """Видалити запис за його ідентифікатором."""
    try:
        repository.delete_record(record_id)
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except sqlite3.Error as exc:
        logger.exception("Помилка БД під час видалення запису")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка сервера під час роботи з базою даних.",
        ) from exc
