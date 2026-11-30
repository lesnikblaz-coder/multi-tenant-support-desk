from fastapi import FastAPI

from src.api.v1.auth import v1auth
from src.exceptions.handler import register_exception_handlers

app = FastAPI()

register_exception_handlers(app)

app.include_router(v1auth)