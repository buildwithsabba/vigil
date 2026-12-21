from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from . import billing, users

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["https://saas.example"],
                   allow_credentials=True, allow_methods=["GET", "POST", "DELETE"],
                   allow_headers=["Authorization", "Content-Type"])
app.include_router(billing.router)
app.include_router(users.router)
