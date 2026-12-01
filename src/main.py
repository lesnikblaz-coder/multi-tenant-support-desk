from fastapi import FastAPI

from src.exceptions.handler import register_exception_handlers
from src.api.v1.auth import v1auth
from src.api.v1.users import v1user

app = FastAPI()

register_exception_handlers(app)

app.include_router(v1auth)
app.include_router(v1user)