from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    database_url: str = "postgresql+asyncpg://localhost/shop"
    jwt_secret: str = ""
    payments_api_url: str = "https://api.payments.example.com"
    payments_api_key: str = ""


settings = Settings()
