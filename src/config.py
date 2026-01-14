"""
=============================================================================
Kali MCP Server - Configuration
=============================================================================
Settings and configuration management
=============================================================================
"""

import warnings
warnings.filterwarnings("ignore")

import os
from pathlib import Path
from typing import Optional

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""
    
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
    )
    
    # Server settings
    server_host: str = "0.0.0.0"
    server_port: int = 8010
    debug: bool = False
    
    # Tool settings
    default_timeout: int = 300
    max_timeout: int = 3600
    max_threads: int = 50
    
    # Output settings
    output_dir: Path = Path("/app/outputs")
    log_dir: Path = Path("/app/logs")
    
    # API Keys (optional)
    wpscan_api_token: Optional[str] = None
    
    # Rate limiting
    rate_limit_enabled: bool = True
    rate_limit_requests: int = 100
    rate_limit_window: int = 60
    
    # Security
    allowed_networks: list[str] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]


# Singleton instance
settings = Settings()
