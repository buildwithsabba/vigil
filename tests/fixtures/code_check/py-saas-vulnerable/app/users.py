import os

import jwt
from fastapi import APIRouter, Header

from .db import execute

router = APIRouter()
SECRET = os.environ.get("JWT_SECRET", "change-me")


def current_user(authorization: str):
    token = authorization.removeprefix("Bearer ")
    return jwt.decode(token, options={"verify_signature": False})


@router.delete("/admin/users/{user_id}")
async def delete_user(user_id: str):
    execute("delete from users where id = %s", (user_id,))
    return {"deleted": user_id}


@router.get("/me")
async def me(authorization: str = Header(...)):
    return current_user(authorization)
