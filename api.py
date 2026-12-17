"""REST API для работы с пользователями и их ролями."""

import jwt
import uvicorn
from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select
from sqlalchemy.orm import Session

from config import get_session, settings
from dependencies import get_current_user, require_role
from models import Role, User
from response_models import (
    RefreshRequest,
    Token,
    UserCreate,
    UserOut,
    UserRegister,
    UserResponse,
    UserUpdate,
)
from security import (
    create_access_token,
    create_refresh_token,
    hash_password,
    verify_password,
)

app = FastAPI(
    title="FastAPI + SQLAlchemy ORM + JWT",
    description="API для учёта пользователей и их ролей с JWT-авторизацией",
    version="1.0.0",
)


def _get_role_by_name(session: Session, role_name: str) -> Role | None:
    return session.execute(
        select(Role).where(Role.name == role_name)
    ).scalar_one_or_none()


def _to_response(user: User) -> UserResponse:
    return UserResponse(
        id=user.id,
        name=user.name,
        role=user.role.name if user.role else None,
    )


@app.post("/auth/register", status_code=201, response_model=UserOut)
def register(data: UserRegister, session: Session = Depends(get_session)):
    if session.execute(
        select(User).where(User.username == data.username)
    ).scalar_one_or_none():
        raise HTTPException(status_code=400, detail="Логин занят")

    role = _get_role_by_name(session, "user")
    if role is None:
        role = Role(name="user")
        session.add(role)
        session.flush()

    user = User(
        username=data.username,
        name=data.username,
        hashed_password=hash_password(data.password),
        role=role,
    )
    session.add(user)
    session.commit()
    session.refresh(user)
    return UserOut(id=user.id, username=user.username, role=user.role.name)


@app.post("/auth/login", response_model=Token)
def login(
    form: OAuth2PasswordRequestForm = Depends(),
    session: Session = Depends(get_session),
):
    user = session.execute(
        select(User).where(User.username == form.username)
    ).scalar_one_or_none()
    if user is None or not verify_password(form.password, user.hashed_password):
        raise HTTPException(
            status_code=401,
            detail="Неверный логин или пароль",
            headers={"WWW-Authenticate": "Bearer"},
        )

    access = create_access_token(user.id, user.role.name)
    refresh = create_refresh_token(user.id, user.role.name)
    user.refresh_token = refresh
    session.commit()
    return {
        "access_token": access,
        "refresh_token": refresh,
        "token_type": "bearer",
    }


@app.post("/auth/refresh", response_model=Token)
def refresh(data: RefreshRequest, session: Session = Depends(get_session)):
    try:
        payload = jwt.decode(
            data.refresh_token,
            settings.secret_key,
            algorithms=[settings.algorithm],
            options={"require": ["exp", "sub"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(status_code=401, detail="Срок refresh-токена истёк") from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=401, detail="Неверный refresh-токен") from exc

    user = session.get(User, int(payload["sub"]))
    if (
        user is None
        or not user.is_active
        or payload.get("type") != "refresh"
        or user.refresh_token != data.refresh_token
    ):
        raise HTTPException(status_code=401, detail="Неверный refresh-токен")

    return {
        "access_token": create_access_token(user.id, user.role.name),
        "refresh_token": data.refresh_token,
        "token_type": "bearer",
    }


@app.post("/auth/logout")
def logout(user: User = Depends(get_current_user), session: Session = Depends(get_session)):
    user.refresh_token = None
    session.commit()
    return {"detail": "Выполнен выход из системы"}


@app.get("/users/me", response_model=UserOut)
def read_me(user: User = Depends(get_current_user)):
    return UserOut(id=user.id, username=user.username, role=user.role.name)


@app.get("/users/{user_id}", response_model=UserResponse | None)
def get_user(
    user_id: int,
    session: Session = Depends(get_session),
    _: User = Depends(get_current_user),
):
    try:
        user = session.execute(
            select(User).where(User.id == user_id)
        ).scalar_one_or_none()
        return _to_response(user) if user else None
    except Exception:
        return None


@app.post("/users", response_model=UserResponse)
def create_user(
    payload: UserCreate,
    session: Session = Depends(get_session),
    _: User = Depends(get_current_user),
):
    try:
        role = _get_role_by_name(session, payload.role)
        if role is None:
            raise HTTPException(
                status_code=404,
                detail=f'Роль "{payload.role}" не найдена',
            )

        user = User(
            name=payload.name,
            username=payload.username,
            hashed_password=hash_password(payload.password),
            role=role,
        )
        session.add(user)
        session.commit()
        session.refresh(user)
        return _to_response(user)
    except HTTPException:
        raise
    except Exception as exc:
        session.rollback()
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.put("/users/{user_id}", response_model=UserResponse)
def update_user(
    user_id: int,
    payload: UserUpdate,
    session: Session = Depends(get_session),
    _: User = Depends(get_current_user),
):
    try:
        user = session.get(User, user_id)
        if user is None:
            raise HTTPException(
                status_code=404,
                detail=f"Пользователь с id {user_id} не найден",
            )

        if payload.name is not None:
            user.name = payload.name
        if payload.role is not None:
            role = _get_role_by_name(session, payload.role)
            if role is None:
                raise HTTPException(
                    status_code=404,
                    detail=f'Роль "{payload.role}" не найдена',
                )
            user.role = role

        session.commit()
        session.refresh(user)
        return _to_response(user)
    except HTTPException:
        raise
    except Exception as exc:
        session.rollback()
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.delete("/users/{user_id}", response_model=UserResponse)
def delete_user(
    user_id: int,
    session: Session = Depends(get_session),
    _: User = Depends(require_role("admin")),
):
    try:
        user = session.get(User, user_id)
        if user is None:
            raise HTTPException(
                status_code=404,
                detail=f"Пользователь с id {user_id} не найден",
            )

        deleted = _to_response(user)
        session.delete(user)
        session.commit()
        return deleted
    except HTTPException:
        raise
    except Exception as exc:
        session.rollback()
        raise HTTPException(status_code=500, detail=str(exc)) from exc


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)
