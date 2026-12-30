from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import User
from ..security import admin_user, create_token, current_user, hash_password, new_api_key, verify_password

router = APIRouter(prefix="/api", tags=["auth"])


class LoginIn(BaseModel):
    username: str
    password: str


class UserIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=8)
    display_name: str | None = None
    is_admin: bool = False


class UserPatch(BaseModel):
    password: str | None = Field(default=None, min_length=8)
    display_name: str | None = None
    is_admin: bool | None = None
    is_active: bool | None = None


class PasswordChange(BaseModel):
    current_password: str
    new_password: str = Field(min_length=8)


def user_dict(u: User) -> dict:
    return {"id": u.id, "username": u.username, "display_name": u.display_name, "is_admin": u.is_admin,
            "is_active": u.is_active, "has_api_key": bool(u.api_key_hash)}


@router.post("/auth/login")
def login(body: LoginIn, db: Session = Depends(get_db)):
    u = db.scalar(select(User).where(User.username == body.username))
    if not u or not u.is_active or not verify_password(body.password, u.password_hash):
        raise HTTPException(401, "Invalid username or password")
    return {"token": create_token(u), "user": user_dict(u)}


@router.get("/auth/me")
def me(user: User = Depends(current_user)):
    return user_dict(user)


@router.post("/auth/api-key")
def rotate_api_key(user: User = Depends(current_user), db: Session = Depends(get_db)):
    key, h = new_api_key()
    user.api_key_hash = h
    db.commit()
    return {"api_key": key}


@router.post("/auth/password")
def change_password(body: PasswordChange, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(400, "Current password is wrong")
    user.password_hash = hash_password(body.new_password)
    db.commit()
    return {"ok": True}


@router.get("/users")
def list_users(_: User = Depends(admin_user), db: Session = Depends(get_db)):
    return [user_dict(u) for u in db.scalars(select(User).order_by(User.username)).all()]


@router.post("/users")
def create_user(body: UserIn, _: User = Depends(admin_user), db: Session = Depends(get_db)):
    if db.scalar(select(User).where(User.username == body.username)):
        raise HTTPException(409, "Username taken")
    u = User(username=body.username, display_name=body.display_name, is_admin=body.is_admin,
             password_hash=hash_password(body.password))
    db.add(u)
    db.commit()
    return user_dict(u)


@router.patch("/users/{uid}")
def update_user(uid: int, body: UserPatch, me_: User = Depends(admin_user), db: Session = Depends(get_db)):
    u = db.get(User, uid)
    if not u:
        raise HTTPException(404, "User not found")
    if body.password:
        u.password_hash = hash_password(body.password)
    if body.display_name is not None:
        u.display_name = body.display_name
    if body.is_admin is not None and u.id != me_.id:
        u.is_admin = body.is_admin
    if body.is_active is not None and u.id != me_.id:
        u.is_active = body.is_active
    db.commit()
    return user_dict(u)
