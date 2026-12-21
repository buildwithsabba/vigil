import os

import jwt
from fastapi import APIRouter, Depends, Header, HTTPException

from .db import execute

router = APIRouter()
SECRET = os.environ["JWT_SECRET"]


def current_user(authorization: str = Header(...)):
    token = authorization.removeprefix("Bearer ")
    try:
        return jwt.decode(token, SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="invalid token")


def require_admin(user=Depends(current_user)):
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="admins only")
    return user


@router.delete("/admin/users/{user_id}")
async def delete_user(user_id: str, admin=Depends(require_admin)):
    execute("delete from users where id = %s", (user_id,))
    return {"deleted": user_id}


@router.get("/me")
async def me(user=Depends(current_user)):
    return user
