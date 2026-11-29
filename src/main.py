from fastapi import FastAPI

from src.api.v1.auth import v1auth

app = FastAPI()

app.include_router(v1auth)