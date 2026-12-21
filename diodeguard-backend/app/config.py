from functools import lru_cache
from typing import List, Optional
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "DiodeGuard"
    database_url: str = "sqlite:///./diodeguard.db"
    jwt_secret: str = "diodeguard-dev-secret-key-change-me"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 120
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    ingest_api_key: str = "diodeguard-live-ingest-secret-2026"
    model_dir: str = "ml_models"
    enable_simulator: bool = False
    alert_webhook_url: Optional[str] = None
    simulator_min_interval: float = 1.0
    simulator_max_interval: float = 2.0

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    @property
    def cors_origin_list(self) -> List[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
