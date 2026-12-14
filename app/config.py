"""Application settings loaded from environment variables."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration for the SysPulse API."""

    model_config = SettingsConfigDict(env_prefix="SYSPULSE_", extra="ignore")

    database_url: str = "postgresql+psycopg://syspulse:syspulse@localhost:5432/syspulse"
    api_key: str = "dev-syspulse-key"
    webhook_url: str | None = None

    cpu_warn_threshold: float = 85.0
    cpu_crit_threshold: float = 95.0
    memory_warn_threshold: float = 85.0
    disk_crit_threshold: float = 90.0
    ssh_failed_crit_threshold: int = 5
    hardening_warn_threshold: int = 80
    hardening_crit_threshold: int = 60

    model_config_database_env: str = ""

    @property
    def resolved_database_url(self) -> str:
        """Allow standard DATABASE_URL or TEST_DATABASE_URL override."""
        import os

        return (
            os.getenv("DATABASE_URL")
            or os.getenv("TEST_DATABASE_URL")
            or self.database_url
        )


@lru_cache
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
