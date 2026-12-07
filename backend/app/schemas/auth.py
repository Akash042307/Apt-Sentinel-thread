"""Pydantic schemas for authentication, users, roles, sessions, and login history."""

from datetime import datetime
from typing import Optional
import re

from pydantic import BaseModel, Field, field_validator


EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    email: str = Field(min_length=5, max_length=255)
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)
    department: Optional[str] = Field(default="SOC Operations", max_length=100)

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        clean = v.strip().lower()
        if not EMAIL_RE.match(clean):
            raise ValueError("Invalid email address format.")
        return clean

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str) -> str:
        clean = v.strip()
        if not re.match(r"^[a-zA-Z0-9._-]+$", clean):
            raise ValueError("Username may contain only letters, digits, dots, underscores, and hyphens.")
        return clean


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255, description="Email address or username")
    password: str = Field(min_length=1, max_length=128)
    mfa_code: Optional[str] = Field(default=None, max_length=16)


class FirebaseLoginRequest(BaseModel):
    id_token: str = Field(min_length=20, max_length=8192)
    display_name: Optional[str] = Field(default=None, max_length=120)
    phone_number: Optional[str] = Field(default=None, max_length=32)


class UserProfileResponse(BaseModel):
    id: int
    uid: str
    username: str
    email: str
    full_name: str
    displayName: str
    role: str
    department: Optional[str] = None
    tenant_id: int = 1
    mfa_enabled: bool = False
    is_active: bool
    last_login_at: Optional[datetime] = None
    created_at: datetime


class AuthTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_at: datetime
    user: UserProfileResponse


class ProfileUpdateRequest(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    department: Optional[str] = Field(default=None, max_length=100)
    current_password: Optional[str] = Field(default=None, max_length=128)
    new_password: Optional[str] = Field(default=None, min_length=8, max_length=128)


class UpdateRoleRequest(BaseModel):
    role: str = Field(min_length=2, max_length=64)


class UpdateStatusRequest(BaseModel):
    is_active: bool
