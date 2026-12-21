from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from . import billing, users

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True,
                   allow_methods=["*"], allow_headers=["*"])
app.include_router(billing.router)
app.include_router(users.router)
