from fastapi import Request, FastAPI
from fastapi.responses import JSONResponse

from src.exceptions.custom import AppException

def register_exception_handlers(app: FastAPI):

    @app.exception_handler(AppException)
    async def app_exception_handler(
            request: Request,
            exc: AppException
    ):
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=exc.headers
        )