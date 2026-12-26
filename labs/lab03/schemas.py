"""Pydantic-моделі запитів і відповідей для Web API."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from labs.lab03.config import MAX_VALUE, MIN_VALUE

RecordStatus = Literal["new", "in_progress", "done"]


class CategoryCreate(BaseModel):
    """Модель створення категорії."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    name: str = Field(min_length=2, max_length=40, description="Назва категорії")


class CategoryRead(CategoryCreate):
    """Модель читання категорії."""

    id: int = Field(gt=0)


class RecordCreate(BaseModel):
    """Модель створення запису аудиту."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    code: str = Field(min_length=3, max_length=40, description="Унікальний код запису")
    title: str = Field(min_length=3, max_length=120, description="Назва знахідки")
    category_id: int = Field(gt=0, description="Ідентифікатор категорії")
    value: float = Field(
        ge=MIN_VALUE,
        le=MAX_VALUE,
        allow_inf_nan=False,
        description="Навчальна оцінка ризику (0–10, score)",
    )
    status: RecordStatus = Field(description="Стан опрацювання знахідки")


class RecordReplace(RecordCreate):
    """Модель повної заміни змінюваних полів запису (PUT)."""


class RecordRead(RecordCreate):
    """Модель читання запису з назвою категорії."""

    id: int = Field(gt=0)
    category_name: str


class StudentRead(BaseModel):
    """Модель даних студента з shared/student.py."""

    student_name: str
    group_name: str
    variant_number: int
