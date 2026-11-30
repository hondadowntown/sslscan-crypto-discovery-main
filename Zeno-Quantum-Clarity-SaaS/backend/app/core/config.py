from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "Zeno Quantum Clarity SaaS"
    api_prefix: str = "/api/v1"
    database_url: str = "sqlite:///./zeno_saas.db"
    secret_key: str = "dev-secret-key-change-in-production-64-chars-minimum"
    access_token_expire_minutes: int = 60
    cors_origins: str = "http://127.0.0.1:3000,http://localhost:3000"
    enable_mock_endpoints: bool = True
    max_failed_logins: int = 5


settings = Settings()
