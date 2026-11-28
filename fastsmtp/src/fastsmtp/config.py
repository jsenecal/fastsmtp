"""FastSMTP configuration using pydantic-settings."""

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal
from uuid import uuid4

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from fastsmtp.net import parse_networks


class DatabaseSettings(BaseSettings):
    """The settings needed to reach the database, and nothing else.

    ``alembic/env.py`` loads this view rather than the full :class:`Settings`,
    so ``fastsmtp db upgrade`` works with only ``FASTSMTP_DATABASE_URL`` set
    and is not held to the requirements of a serving process -- the root API
    key, the S3 cross-field rules -- which a one-off migration Job has no use
    for. ``Settings`` inherits from this class so the prefix, ``.env``
    handling and the field itself cannot drift between the two.
    """

    model_config = SettingsConfigDict(
        env_prefix="FASTSMTP_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    #: The default is written as a ``SecretStr`` rather than a plain string on
    #: purpose: pydantic does not validate defaults, so a ``str`` here would
    #: survive as a ``str`` and break ``database_dsn`` for anyone who configured
    #: nothing.
    database_url: SecretStr = Field(
        default=SecretStr("postgresql+asyncpg://fastsmtp:fastsmtp@localhost:5432/fastsmtp"),
        description="Database connection URL (postgresql+asyncpg://...)",
    )

    @property
    def database_dsn(self) -> str:
        """The database URL as a plain string, for the code that opens a connection.

        ``database_url`` is a ``SecretStr`` because it carries the database
        password, and an unmasked field is echoed by anything that renders the
        settings -- ``show-config``, a repr, a traceback that holds one in a
        frame local (issue #140). Read it through here, never with
        ``.get_secret_value()`` at the call site, so the unmasked value exists
        only where a connection is actually being made.
        """
        return self.database_url.get_secret_value()


class Settings(DatabaseSettings):
    """Application settings loaded from environment variables."""

    # SMTP Server
    smtp_host: str = "0.0.0.0"
    smtp_port: int = 2525
    smtp_tls_port: int = 4650
    smtp_tls_cert: Path | None = None
    smtp_tls_key: Path | None = None
    smtp_require_starttls: bool = False
    smtp_max_message_size: int = Field(
        default=10 * 1024 * 1024,  # 10MB
        description="Maximum email message size in bytes",
    )
    smtp_line_length_limit: int = Field(
        default=64 * 1024,  # 64 KiB
        ge=1000,
        description=(
            "Longest line accepted during DATA, in bytes including CRLF. RFC 5321 "
            "4.5.3.1.6 makes 1000 the minimum a server must accept; senders such as "
            "Exchange Online relay longer HTML lines unwrapped."
        ),
    )
    smtp_tls_hot_reload: bool = Field(
        default=False,
        description="Enable automatic TLS certificate reload when files change.",
    )
    smtp_tls_reload_interval: int = Field(
        default=300,
        description="Interval (seconds) to check for TLS certificate changes. Default 5 minutes.",
    )

    # Email authentication
    smtp_verify_dkim: bool = True
    smtp_verify_spf: bool = True
    smtp_reject_dkim_fail: bool = False
    smtp_reject_spf_fail: bool = False

    # API Server
    api_host: str = "0.0.0.0"
    api_port: int = 8000

    # CORS settings
    cors_origins: list[str] = Field(
        default_factory=list,
        description="Allowed CORS origins. Empty disables CORS. ['*'] for dev only.",
    )

    # Database (PostgreSQL) -- database_url is inherited from DatabaseSettings
    database_pool_size: int = 5
    database_pool_max_overflow: int = 10
    database_echo: bool = False

    # Webhook defaults
    webhook_timeout: int = 30
    webhook_max_retries: int = 5
    webhook_retry_base_delay: float = 1.0
    webhook_max_inline_attachment_size: int = Field(
        default=10 * 1024 * 1024,  # 10MB
        description="Maximum attachment size to include inline in webhook payload (bytes). "
        "Only applies when attachment_storage='inline'. Larger attachments include metadata only.",
    )
    webhook_max_inline_payload_size: int = Field(
        default=50 * 1024 * 1024,  # 50MB
        description="Maximum total webhook payload size for inline storage (bytes). "
        "Payloads exceeding this will have body/attachments truncated.",
    )
    webhook_allowed_internal_domains: list[str] = Field(
        default_factory=list,
        description="Hostnames (and their subdomains) allowed to bypass SSRF protection. "
        "Bypasses BOTH the private/internal IP-range check AND the blocked-hostname set "
        "(localhost, metadata aliases). For an allowlisted entry, FastSMTP trusts whatever "
        "IP the DNS chain returns at connect time, so use only for hostnames whose DNS "
        "infrastructure you control. Subdomain matching makes dangling DNS records under "
        "an allowlisted parent a takeover risk; prefer the most specific hostname.",
    )

    # Attachment Storage
    attachment_storage: Literal["inline", "s3"] = Field(
        default="inline",
        description="Storage backend for attachments: 'inline' (base64 in payload) or 's3'",
    )
    s3_endpoint_url: str | None = Field(
        default=None,
        description="S3 endpoint URL (for MinIO/Ceph). None = AWS default",
    )
    s3_bucket: str | None = Field(
        default=None,
        description="S3 bucket name for attachments",
    )
    s3_access_key: SecretStr | None = Field(
        default=None,
        description="S3 access key ID",
    )
    s3_secret_key: SecretStr | None = Field(
        default=None,
        description="S3 secret access key",
    )
    s3_region: str = Field(
        default="us-east-1",
        description="S3 region",
    )
    s3_prefix: str = Field(
        default="attachments",
        description="S3 key prefix for attachments",
    )
    s3_presigned_urls: bool = Field(
        default=False,
        description="Include presigned URLs in webhook payload",
    )
    s3_presigned_url_expiry: int = Field(
        default=3600,
        description="Presigned URL expiry in seconds",
    )

    # Raw Message Preservation
    preserve_raw_message: bool = Field(
        default=False,
        description="Preserve the complete raw MIME message in S3 for every domain that "
        "does not override this. Domains and rules can enable it individually.",
    )
    preserve_raw_required: bool = Field(
        default=False,
        description="Treat raw message preservation as mandatory. When True, an S3 upload "
        "failure rejects the message with a temporary SMTP error so the sender retries. "
        "When False, the failure is logged and delivery continues.",
    )
    s3_raw_prefix: str = Field(
        default="raw",
        description="S3 key prefix for preserved raw messages",
    )

    # Metrics endpoint access control
    metrics_allowed_ips: list[str] = Field(
        default_factory=list,
        description="IP addresses or CIDR prefixes allowed to scrape /metrics. "
        "Empty (default) leaves the endpoint unrestricted. Metrics expose message "
        "volumes, queue depth and authentication failure rates, so restrict this "
        "whenever the API port is reachable beyond your monitoring network.",
    )
    metrics_trusted_proxies: list[str] = Field(
        default_factory=list,
        description="IP addresses or CIDR prefixes of reverse proxies whose "
        "X-Forwarded-For header may be trusted when checking metrics_allowed_ips. "
        "Empty (default) means the header is never trusted and the socket peer is "
        "used. Only list proxies you control: anything listed here can assert an "
        "arbitrary client address.",
    )

    # Dead Letter Queue
    dlq_webhook_url: str | None = Field(
        default=None,
        description="Webhook URL to notify when deliveries are exhausted (dead letter queue). "
        "Receives JSON payload with delivery details for alerting/monitoring.",
    )

    # Queue Backpressure
    queue_max_pending: int | None = Field(
        default=None,
        description="Maximum pending deliveries before rejecting new emails. "
        "None = unlimited (default). Prevents unbounded queue growth.",
    )
    queue_backpressure_action: str = Field(
        default="reject",
        description="Action when queue is full: 'reject' (451 temp error) or "
        "'drop' (accept but don't queue). Reject allows sender to retry later.",
    )

    # Security
    root_api_key: SecretStr = Field(
        ...,
        description="Root API key for initial superuser access",
    )
    api_key_hash_algorithm: str = "sha256"
    encryption_keys: list[str] = Field(
        default_factory=list,
        description="Keys for encrypting sensitive columns at rest, in priority order. "
        "The first key encrypts; every key is tried when decrypting, which is what makes "
        "rotation possible: prepend the new key and keep the old one until the estate is "
        "converted. Empty (the default) stores those columns in clear, as before.",
    )

    # K8s/Operations
    instance_id: str = Field(default_factory=lambda: os.getenv("HOSTNAME", uuid4().hex[:8]))

    # Worker settings
    worker_poll_interval: float = 1.0
    worker_batch_size: int = 10

    # Delivery log cleanup
    delivery_log_retention_days: int = 90
    delivery_log_cleanup_interval_hours: int = 24
    delivery_log_cleanup_enabled: bool = True
    delivery_log_cleanup_batch_size: int = 1000
    delivery_log_cleanup_max_per_run: int = Field(
        default=100000,
        description="Maximum records to delete per cleanup run. Prevents long-running deletes.",
    )
    delivery_log_cleanup_batch_delay_ms: int = Field(
        default=100,
        description="Delay between batch deletes (ms) to reduce database load.",
    )

    # Soft delete
    soft_delete_retention_days: int | None = Field(
        default=None,
        ge=1,
        description="Days a soft-deleted user, API key, domain or recipient stays restorable "
        "before the cleanup worker purges it permanently. None (default) never purges "
        "automatically.",
    )

    # Rules engine
    rules_max_body_size: int = Field(
        default=1024 * 1024,  # 1MB
        description="Maximum body size (bytes) to evaluate in rules. Larger bodies are truncated.",
    )

    # Rate limiting (requires Redis for distributed)
    redis_url: str | None = Field(
        default=None,
        description="Redis/Valkey URL for rate limiting (e.g., redis://localhost:6379/0)",
    )
    rate_limit_enabled: bool = Field(
        default=True,
        description="Enable rate limiting (requires redis_url to be set)",
    )
    rate_limit_requests_per_minute: int = Field(
        default=100,
        description="Maximum API requests per minute per API key",
    )
    rate_limit_auth_attempts_per_minute: int = Field(
        default=5,
        description="Maximum authentication attempts per minute per IP",
    )

    # SMTP Rate Limiting (in-memory, per-instance)
    smtp_rate_limit_enabled: bool = Field(
        default=True,
        description="Enable SMTP rate limiting per client IP",
    )
    smtp_rate_limit_connections_per_minute: int = Field(
        default=30,
        description="Maximum SMTP connections per minute per IP",
    )
    smtp_rate_limit_messages_per_minute: int = Field(
        default=60,
        description="Maximum SMTP messages per minute per IP",
    )
    smtp_rate_limit_recipients_per_message: int = Field(
        default=100,
        description="Maximum recipients per SMTP message",
    )

    verify_encryption_on_startup: bool = Field(
        default=True,
        description=(
            "Refuse to start when the database holds encrypted columns and no "
            "encryption key is configured. Disable only if you are deliberately "
            "running a process that must not read those columns."
        ),
    )

    verify_schema_on_startup: bool = Field(
        default=True,
        description=(
            "Refuse to start when the database is behind the migrations shipped "
            "with this build. Disable only if migrations are applied out of band "
            "and the startup check gets in the way."
        ),
    )

    @property
    def s3_configured(self) -> bool:
        """Whether bucket and credentials are available to talk to S3."""
        return bool(self.s3_bucket and self.s3_access_key and self.s3_secret_key)

    def missing_s3_settings(self) -> list[str]:
        """Names of the S3 settings still required to talk to S3."""
        missing = []
        if not self.s3_bucket:
            missing.append("s3_bucket")
        if not self.s3_access_key:
            missing.append("s3_access_key")
        if not self.s3_secret_key:
            missing.append("s3_secret_key")
        return missing

    def raw_preservation_unavailable(self) -> str | None:
        """Why raw message preservation cannot be enabled, or ``None`` if it can.

        The per-domain and per-rule flags are stored in the database but acted
        on by the SMTP server, so one set while S3 is unconfigured is accepted
        and then silently does nothing. Both writers of those flags refuse it:
        the API turns this into a 422 (``api.validation``) and the server CLI
        prints it and exits 1. The condition and the wording live here so the
        two cannot drift, and so the CLI does not have to import FastAPI to
        ask the question.
        """
        missing = self.missing_s3_settings()
        if not missing:
            return None
        return (
            "Raw message preservation requires S3 storage to be configured. "
            f"Missing settings: {', '.join(missing)}"
        )

    @model_validator(mode="after")
    def validate_smtp_line_length(self) -> "Settings":
        """Keep the DATA line limit within one message.

        The limit sizes the stream buffer aiosmtpd also reads command and AUTH
        lines with, before any authentication, so it must not be unbounded. A
        line longer than the largest accepted message is never useful.
        """
        if self.smtp_line_length_limit > self.smtp_max_message_size:
            raise ValueError(
                f"smtp_line_length_limit ({self.smtp_line_length_limit}) must not exceed "
                f"smtp_max_message_size ({self.smtp_max_message_size})"
            )
        return self

    @model_validator(mode="after")
    def validate_metrics_access(self) -> "Settings":
        """Reject malformed metrics access entries at startup.

        A typo must not be silently skipped: an allowlist that fails open is
        worse than no allowlist, because the operator believes it is enforced.
        """
        for field_name in ("metrics_allowed_ips", "metrics_trusted_proxies"):
            try:
                parse_networks(getattr(self, field_name))
            except ValueError as e:
                raise ValueError(f"{field_name}: {e}") from e
        return self

    @model_validator(mode="after")
    def validate_encryption_keys(self) -> "Settings":
        """Reject an unusable encryption key at startup rather than on first write.

        A key that cannot build a cipher would otherwise surface as a failure on
        the first row touched, long after the process reported itself healthy.
        """
        from fastsmtp.crypto import KeyConfigurationError, build_cipher

        try:
            build_cipher(self.encryption_keys)
        except KeyConfigurationError as e:
            raise ValueError(f"encryption_keys: {e}") from e
        return self

    @model_validator(mode="after")
    def validate_s3_config(self) -> "Settings":
        """Validate S3 configuration for every feature that depends on it."""
        missing = self.missing_s3_settings()
        if not missing:
            return self

        if self.attachment_storage == "s3":
            raise ValueError(f"S3 storage requires: {', '.join(missing)}")
        if self.preserve_raw_message:
            raise ValueError(f"preserve_raw_message requires: {', '.join(missing)}")
        if self.preserve_raw_required:
            raise ValueError(f"preserve_raw_required requires: {', '.join(missing)}")
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Get cached settings instance.

    Settings are cached after first load. Use clear_settings_cache()
    to reload settings (e.g., in tests or after environment changes).
    """
    # root_api_key is loaded from environment by pydantic-settings
    return Settings()  # type: ignore[call-arg]


def clear_settings_cache() -> None:
    """Clear the settings cache.

    Call this to force settings to be reloaded on the next get_settings() call.
    Useful in tests to ensure test isolation or when environment variables change.
    """
    get_settings.cache_clear()
