# ai-security-agent/app/models.py
import base64
import binascii
from typing import Optional, Dict, Any, List
from pydantic import BaseModel, Field, field_validator


class EventData(BaseModel):
    event_type: str
    user_id: Optional[str] = None
    data: Dict[str, Any] = Field(default_factory=dict)
    source_ip: Optional[str] = None


class WebsiteMonitorConfig(BaseModel):
    url: str
    check_interval: int = Field(default=300, ge=15, le=86400)
    check_ssl: bool = True

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        from urllib.parse import urlsplit

        parsed = urlsplit(value)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username
            or parsed.password
        ):
            raise ValueError("URL must be an absolute HTTP or HTTPS URL")
        try:
            parsed.port
        except ValueError as exc:
            raise ValueError("URL contains an invalid port") from exc
        return value


class WebsiteHealth(BaseModel):
    url: str
    status: str
    response_time: float
    last_check: float
    ssl_days_remaining: Optional[int] = None
    errors: List[str] = Field(default_factory=list)


class RiskScore(BaseModel):
    score: float
    factors: List[str]
    severity: str


class ReportRequest(BaseModel):
    trend_chart_img: str = Field(max_length=5_000_000)
    severity_chart_img: str = Field(max_length=5_000_000)

    @field_validator("trend_chart_img", "severity_chart_img")
    @classmethod
    def validate_chart_image(cls, value: str) -> str:
        prefix = "data:image/png;base64,"
        if not value.startswith(prefix):
            raise ValueError("Chart images must be PNG data URLs")
        try:
            image_data = base64.b64decode(value[len(prefix):], validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("Chart image contains invalid base64 data") from exc
        if not image_data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("Chart image is not a valid PNG")
        return value
