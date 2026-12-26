"""Конфігурація предметної області для варіанта 15."""

VARIANT_NUMBER = 15
APP_TITLE = "Реєстр ризиків налаштування робочих станцій"
APP_DESCRIPTION = (
    "Web API для обліку знахідок аудиту налаштувань робочих станцій. "
    "Категорія визначає напрям перевірки (updates, permissions, protection), "
    "value — навчальну оцінку ризику (0–10, одиниця: score), "
    "поріг ризику: 8.0, status — стан опрацювання (new, in_progress, done)."
)

UNIT = "score"
THRESHOLD = 8.0
MIN_VALUE = 0.0
MAX_VALUE = 10.0

ALLOWED_STATUSES = ("new", "in_progress", "done")
