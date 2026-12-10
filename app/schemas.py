"""Strict Pydantic v2 request/response schemas with mass-assignment protection."""

from __future__ import annotations

import re
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator

_USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,50}$")
_DISPLAY_NAME_RE = re.compile(r"^[a-zA-Z0-9 .,'_-]{2,80}$")
_EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+\-]{1,64}@[a-zA-Z0-9.\-]{1,189}\.[a-zA-Z]{2,24}$")


def _validate_safe_email(v: str) -> str:
    cleaned = v.strip().lower()
    if len(cleaned) > 254 or not _EMAIL_RE.fullmatch(cleaned) or ".." in cleaned:
        raise ValueError("Invalid email address format.")
    return cleaned


SafeEmailStr = Annotated[str, AfterValidator(_validate_safe_email)]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class LoginRequest(StrictModel):
    identifier: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=128)
    remember_me: bool = False
    next_url: str | None = Field(default=None, max_length=200)


class MfaVerifyRequest(StrictModel):
    code: str = Field(..., min_length=6, max_length=6, pattern=r"^\d{6}$")
    next_url: str | None = Field(default=None, max_length=200)


class MfaConfirmRequest(StrictModel):
    code: str = Field(..., min_length=6, max_length=6, pattern=r"^\d{6}$")


class MfaDisableRequest(StrictModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    code: str = Field(..., min_length=6, max_length=6, pattern=r"^\d{6}$")


class ChangePasswordRequest(StrictModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=12, max_length=128)


class ProfileUpdateRequest(StrictModel):
    display_name: str = Field(..., min_length=2, max_length=80)
    email: SafeEmailStr

    @field_validator("display_name")
    @classmethod
    def validate_display_name(cls, v: str) -> str:
        if not _DISPLAY_NAME_RE.fullmatch(v):
            raise ValueError("Display name contains disallowed characters.")
        return v


class AdminCreateUserRequest(StrictModel):
    username: str = Field(..., min_length=3, max_length=50)
    email: SafeEmailStr
    display_name: str = Field(..., min_length=2, max_length=80)
    password: str = Field(..., min_length=12, max_length=128)
    role: Literal["admin", "analyst", "user"] = "user"
    is_active: bool = True

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str) -> str:
        if not _USERNAME_RE.fullmatch(v):
            raise ValueError(
                "Username must be 3-50 characters and contain only letters, digits, ., _, or -."
            )
        return v.lower()

    @field_validator("display_name")
    @classmethod
    def validate_display_name(cls, v: str) -> str:
        if not _DISPLAY_NAME_RE.fullmatch(v):
            raise ValueError("Display name contains disallowed characters.")
        return v


class AdminUpdateUserRequest(StrictModel):
    display_name: str | None = Field(default=None, min_length=2, max_length=80)
    email: SafeEmailStr | None = None
    role: Literal["admin", "analyst", "user"] | None = None
    is_active: bool | None = None
    unlock_account: bool = False

    @field_validator("display_name")
    @classmethod
    def validate_display_name(cls, v: str | None) -> str | None:
        if v is not None and not _DISPLAY_NAME_RE.fullmatch(v):
            raise ValueError("Display name contains disallowed characters.")
        return v


class RegisterRequest(StrictModel):
    """Public self-registration schema. Initial role is always 'user'; elevated requests require admin approval."""

    username: str = Field(..., min_length=3, max_length=50)
    email: SafeEmailStr
    display_name: str = Field(..., min_length=2, max_length=80)
    password: str = Field(..., min_length=12, max_length=128)
    requested_role: Literal["user", "analyst", "admin"] = "user"

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str) -> str:
        if not _USERNAME_RE.fullmatch(v):
            raise ValueError(
                "Username must be 3-50 characters and contain only letters, digits, ., _, or -."
            )
        return v.lower()

    @field_validator("display_name")
    @classmethod
    def validate_display_name(cls, v: str) -> str:
        if not _DISPLAY_NAME_RE.fullmatch(v):
            raise ValueError("Display name contains disallowed characters.")
        return v


class RoleUpgradeRequest(StrictModel):
    requested_role: Literal["analyst", "admin"]
    reason: str = Field(default="", max_length=300)

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, v: str) -> str:
        if "<" in v or ">" in v or any(ord(c) < 32 for c in v):
            raise ValueError("Reason contains disallowed characters.")
        return v


class RoleDecisionRequest(StrictModel):
    note: str = Field(default="", max_length=255)

    @field_validator("note")
    @classmethod
    def validate_note(cls, v: str) -> str:
        if "<" in v or ">" in v or any(ord(c) < 32 for c in v):
            raise ValueError("Review note contains disallowed characters.")
        return v


class ForgotPasswordRequest(StrictModel):
    email: SafeEmailStr


class ResetPasswordRequest(StrictModel):
    token: str = Field(..., min_length=20, max_length=200)
    new_password: str = Field(..., min_length=12, max_length=128)
