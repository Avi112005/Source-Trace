"""Strict schemas for model output that code consumes."""

import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from guardrails.normalize import normalize_text

DOC_TYPES = ("Invoice", "Contract", "Report", "Letter", "Form", "Receipt", "Statement", "ID", "Notes", "Other", "Unknown")


class Classification(BaseModel):
    model_config = ConfigDict(extra="ignore")

    type: Literal[DOC_TYPES] = "Unknown"  # type: ignore[valid-type]
    topic: str = Field(default="", max_length=80)
    sensitivity: Literal["High", "Medium", "Low"] = "Low"

    @field_validator("type", mode="before")
    @classmethod
    def coerce_type(cls, v):
        v = str(v or "").strip().title()
        return v if v in DOC_TYPES else "Other"

    @field_validator("topic", mode="before")
    @classmethod
    def clean_topic(cls, v):
        return normalize_text(str(v or ""))[:80]

    @field_validator("sensitivity", mode="before")
    @classmethod
    def coerce_sensitivity(cls, v):
        v = str(v or "").strip().title()
        return v if v in ("High", "Medium", "Low") else "Medium"


def parse_classification(raw: str | None) -> dict | None:
    """Parse and validate the classifier's JSON. Anything malformed becomes None."""
    if not raw:
        return None
    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            return None
        return Classification.model_validate(data).model_dump()
    except (json.JSONDecodeError, ValidationError, TypeError, ValueError):
        return None
