"""Схеми вхідних даних (Pydantic) — валідація на межі системи."""

from __future__ import annotations

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    field_validator,
    model_validator,
)

from loganalyzer.domain.errors import InvalidInputError
from loganalyzer.domain.models import (
    MAX_REASON_LEN,
    MAX_WINDOW_S,
    MIN_WINDOW_S,
    RuleCondition,
    RuleKind,
)

_TAG_PATTERN = r"^[a-z0-9][a-z0-9_-]{0,31}$"


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class UserRegister(StrictModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class ConditionIn(StrictModel):
    kind: RuleKind
    threshold: int = Field(
        ge=1, le=1_000_000, description="Спрацювання, якщо подій більше"
    )
    slow_ms: int | None = Field(default=None, ge=1, le=600_000)


class RuleCreate(StrictModel):
    name: str = Field(min_length=1, max_length=100)
    condition: ConditionIn
    window: int = Field(
        ge=MIN_WINDOW_S, le=MAX_WINDOW_S, description="Довжина вікна, с"
    )
    tags: list[str] = Field(default_factory=list, max_length=10)

    @field_validator("tags")
    @classmethod
    def _unique_tags(cls, v: list[str]) -> list[str]:
        cleaned = sorted({t.strip().lower() for t in v})
        return cleaned

    @model_validator(mode="after")
    def _check_condition(self) -> RuleCreate:
        try:
            self.to_condition()
        except InvalidInputError as exc:
            raise ValueError(exc.detail) from exc
        return self

    def to_condition(self) -> RuleCondition:
        return RuleCondition(
            kind=self.condition.kind,
            threshold=self.condition.threshold,
            window_s=self.window,
            slow_ms=self.condition.slow_ms,
        )


class RuleUpdate(StrictModel):
    is_active: bool | None = None
    tags: list[str] | None = Field(default=None, max_length=10)


class IncidentClose(StrictModel):
    reason: str = Field(min_length=1, max_length=MAX_REASON_LEN)


class TagCreate(StrictModel):
    name: str = Field(pattern=_TAG_PATTERN)
    description: str = Field(default="", max_length=200)
