"""Ієрархія винятків застосунку.

Кожен клас має стабільний код ``code``, який інтерфейсний шар перетворює
на поле ``type`` відповіді application/problem+json (RFC 9457).
"""


class AppError(Exception):
    code = "internal-error"
    title = "Внутрішня помилка"

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


class NotFoundError(AppError):
    code = "not-found"
    title = "Ресурс не знайдено"


class ConflictError(AppError):
    code = "conflict"
    title = "Конфлікт стану ресурсу"


class PermissionDeniedError(AppError):
    code = "forbidden"
    title = "Недостатньо прав"


class AuthenticationError(AppError):
    code = "unauthorized"
    title = "Потрібна автентифікація"


class InvalidInputError(AppError):
    code = "invalid-input"
    title = "Некоректні вхідні дані"


class PayloadTooLargeError(AppError):
    code = "payload-too-large"
    title = "Файл перевищує допустимий розмір"


class SourceUnavailableError(AppError):
    code = "source-unavailable"
    title = "Зовнішнє джерело недоступне"


class LineParseError(ValueError):
    """Рядок журналу не відповідає комбінованому формату.

    Не є AppError: це очікувана ситуація конвеєра, яка обліковується,
    а не повертається клієнту.
    """
