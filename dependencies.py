import jwt
from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from config import get_session, settings
from models import User

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")


def unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status_code=401,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(
    token: str = Depends(oauth2_scheme),
    session: Session = Depends(get_session),
) -> User:
    try:
        payload = jwt.decode(
            token,
            settings.secret_key,
            algorithms=[settings.algorithm],
            options={"require": ["exp", "sub"]},
        )
        if payload.get("type") != "access":
            raise unauthorized("Неверный тип токена")
    except jwt.ExpiredSignatureError as exc:
        raise unauthorized("Срок действия токена истёк") from exc
    except jwt.InvalidTokenError as exc:
        raise unauthorized("Неверный токен") from exc

    try:
        user_id = int(payload["sub"])
    except (TypeError, ValueError) as exc:
        raise unauthorized("Неверный токен") from exc

    user = session.get(User, user_id)
    if user is None or not user.is_active:
        raise unauthorized("Пользователь не найден")
    return user


def require_role(*roles: str):
    def checker(user: User = Depends(get_current_user)) -> User:
        if user.role.name not in roles:
            raise HTTPException(status_code=403, detail="Недостаточно прав")
        return user

    return checker
