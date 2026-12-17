"""Pydantic-модели для запросов и ответов API."""

from pydantic import BaseModel, ConfigDict


class RoleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    role: str | None = None


class UserCreate(BaseModel):
    """Тело POST-запроса: имя, роль, логин и пароль."""

    name: str
    role: str
    username: str
    password: str


class UserUpdate(BaseModel):
    """Тело PUT-запроса: обновляемые поля."""

    name: str | None = None
    role: str | None = None


class UserRegister(BaseModel):
    username: str
    password: str


class Token(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class RefreshRequest(BaseModel):
    refresh_token: str


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    role: str
