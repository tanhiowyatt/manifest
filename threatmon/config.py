"""Application settings.

Where settings come from (in descending priority):

1. command-line parameters (argparse);
2. environment variables and the ``config/.env`` file — every setting in
   ``config/config.json`` can be overridden via ``TM_<SECTION>_<PARAMETER>``
   (API keys and other secrets only in ``config/.env``);
3. other settings — ``config/config.json`` (paths, thresholds, risk formula weights);
4. default values from this module.

Errors in settings files do not stop the program: an invalid value is
replaced with the default, and a warning is logged.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field, fields, is_dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

from .utils import PROJECT_ROOT

DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "config.json"
DEFAULT_ENV_PATH = PROJECT_ROOT / "config" / ".env"

REPORT_FORMATS = ("json", "csv", "both")
RISK_FACTORS = ("cvss", "virustotal", "frequency", "ids_severity")
RISK_LEVEL_KEYS = ("critical", "high", "medium")

_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass
class Thresholds:
    alerts_per_ip: int = 3
    dns_queries_per_ip: int = 20
    ports_per_ip: int = 10
    cvss: float = 7.0


@dataclass
class RiskSettings:
    weights: Dict[str, float] = field(default_factory=lambda: {
        "cvss": 0.35, "virustotal": 0.30, "frequency": 0.20, "ids_severity": 0.15,
    })
    vt_detections_for_max: float = 5.0
    events_for_max: float = 20.0
    levels: Dict[str, float] = field(default_factory=lambda: {
        "critical": 70.0, "high": 45.0, "medium": 20.0,
    })


@dataclass
class VirusTotalSettings:
    enabled: bool = True
    timeout: float = 15.0
    max_retries: int = 2
    retry_backoff: float = 2.0
    rate_limit_wait: float = 20.0
    min_interval: float = 15.0
    max_lookups: int = 10
    cache_ttl_hours: float = 24.0


@dataclass
class VulnersSettings:
    enabled: bool = True
    timeout: float = 20.0
    max_retries: int = 2
    retry_backoff: float = 2.0
    rate_limit_wait: float = 10.0
    software_audit: bool = True
    max_vulns_per_software: int = 10


@dataclass
class TelegramSettings:
    enabled: bool = True
    timeout: float = 10.0
    max_messages: int = 10
    min_interval: float = 6.0   # seconds between Telegram notifications (10 per minute)
    send_summary: bool = False


@dataclass
class ResponseSettings:
    block_duration_hours: float = 24.0
    block_live: bool = False


@dataclass
class Secrets:
    """Secrets from the environment. repr=False — so they don't get into the log when printing settings."""

    vt_api_key: str = field(default="", repr=False)
    vulners_api_key: str = field(default="", repr=False)
    telegram_bot_token: str = field(default="", repr=False)
    telegram_chat_id: str = field(default="", repr=False)
    telegram_proxy: str = field(default="", repr=False)

    @classmethod
    def from_env(cls, environ: Optional[Mapping[str, str]] = None) -> "Secrets":
        env = os.environ if environ is None else environ
        return cls(
            vt_api_key=env.get("VT_API_KEY", "").strip(),
            vulners_api_key=env.get("VULNERS_API_KEY", "").strip(),
            telegram_bot_token=env.get("TELEGRAM_BOT_TOKEN", "").strip(),
            telegram_chat_id=env.get("TELEGRAM_CHAT_ID", "").strip(),
            telegram_proxy=env.get("TELEGRAM_PROXY", "").strip(),
        )

    def values(self) -> List[str]:
        """Values that need to be masked in logs."""
        return [v for v in (self.vt_api_key, self.vulners_api_key,
                            self.telegram_bot_token, self.telegram_chat_id,
                            self.telegram_proxy) if v]


@dataclass
class Settings:
    log_path: Path = Path("data/sample_logs/suricata_eve.json")
    output_dir: Path = Path("output")
    logs_dir: Path = Path("logs")
    cache_dir: Path = Path("cache")
    report_format: str = "both"
    watch_interval: float = 5.0
    only_new_logs: bool = False
    thresholds: Thresholds = field(default_factory=Thresholds)
    risk: RiskSettings = field(default_factory=RiskSettings)
    virustotal: VirusTotalSettings = field(default_factory=VirusTotalSettings)
    vulners: VulnersSettings = field(default_factory=VulnersSettings)
    telegram: TelegramSettings = field(default_factory=TelegramSettings)
    response: ResponseSettings = field(default_factory=ResponseSettings)
    secrets: Secrets = field(default_factory=Secrets, repr=False)
    config_path: Optional[Path] = None
    env_path: Optional[Path] = None
    warnings: List[str] = field(default_factory=list, repr=False)
    date_from: Optional[str] = None  # "YYYY-MM-DD" — show events from this date
    date_to: Optional[str] = None    # "YYYY-MM-DD" — show events up to this date
    quiet: bool = False              # concise output — numbers and errors only
    auto_log_gen: bool = True       # auto-generate Suricata log entries (normal + malicious)
    auto_log_gen_interval: int = 60  # seconds between auto-generation batches (10 alerts per batch)

    def resolve_paths(self, base: Path) -> None:
        """Relative paths from config.json are relative to the project root."""
        for name in ("log_path", "output_dir", "logs_dir", "cache_dir"):
            path = Path(getattr(self, name)).expanduser()
            if not path.is_absolute():
                path = base / path
            setattr(self, name, path)


# Fields that cannot be set via config.json.
_NOT_CONFIGURABLE = {"secrets", "config_path", "env_path", "warnings"}


def load_dotenv(path: Path, override: bool = False) -> Dict[str, str]:
    """Reads the .env file (KEY=VALUE) and adds values to os.environ.

    Supports ``#`` comments, the ``export`` prefix and quotes. Already-set
    environment variables are not overwritten (unless ``override`` is set).
    Missing file is not an error: returns an empty dictionary.
    """
    values: Dict[str, str] = {}
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        return values
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if not _ENV_NAME_RE.match(key):
            continue
        if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
            value = value[1:-1]
        else:
            value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
        values[key] = value
        if override or key not in os.environ:
            os.environ[key] = value
    return values


def read_json_config(path: Path, warnings: List[str]) -> Dict[str, Any]:
    """Reads config.json. On missing or corrupted file — empty dict and a warning."""
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        warnings.append(f"Settings file {path} not found — using default values")
        return {}
    except OSError as exc:
        warnings.append(f"Failed to read {path}: {exc} — using default values")
        return {}
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        warnings.append(
            f"Settings file {path} is corrupted (line {exc.lineno}: {exc.msg}) — "
            "using default values"
        )
        return {}
    if not isinstance(data, dict):
        warnings.append(f"Settings file {path} must contain a JSON object — using default values")
        return {}
    return data


def _coerce(value: Any, current: Any) -> Any:
    """Coerces a JSON value to the type of the default value."""
    if isinstance(current, bool):
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.strip().lower() in ("true", "false", "1", "0", "yes", "no"):
            return value.strip().lower() in ("true", "1", "yes")
        raise ValueError("expected true/false")
    if isinstance(value, bool):
        raise ValueError("expected a number or string, not true/false")
    if isinstance(current, int):
        number = float(value)
        if not number.is_integer():
            raise ValueError("expected an integer")
        return int(number)
    if isinstance(current, float):
        return float(value)
    if isinstance(current, Path):
        if not isinstance(value, str) or not value.strip():
            raise ValueError("expected a path (string)")
        return Path(value.strip())
    if isinstance(current, str):
        if not isinstance(value, str):
            raise ValueError("expected a string")
        return value.strip()
    if isinstance(current, dict):
        if not isinstance(value, dict):
            raise ValueError("expected an object")
        merged = dict(current)
        for key, item in value.items():
            if str(key).startswith("_"):
                continue
            if key not in current:
                raise ValueError(f"unknown key {key!r}")
            merged[key] = _coerce(item, current[key])
        return merged
    raise ValueError("unsupported type")


def _apply_section(target: Any, data: Any, prefix: str, warnings: List[str]) -> None:
    if not isinstance(data, dict):
        warnings.append(f"config.json: section '{prefix.rstrip('.')}' must be an object — skipped")
        return
    known = {f.name for f in fields(target)} - _NOT_CONFIGURABLE
    for key, value in data.items():
        if str(key).startswith("_"):
            continue  # comments like "_comment"
        if key not in known:
            warnings.append(f"config.json: unknown parameter '{prefix}{key}' — skipped")
            continue
        current = getattr(target, key)
        if is_dataclass(current):
            _apply_section(current, value, f"{prefix}{key}.", warnings)
            continue
        try:
            setattr(target, key, _coerce(value, current))
        except (TypeError, ValueError) as exc:
            warnings.append(
                f"config.json: invalid value {prefix}{key}={value!r} ({exc}) — "
                f"left {current!r}"
            )


def apply_overrides(settings: Settings, overrides: Mapping[str, Any]) -> None:
    """Applies values of the form {"thresholds.cvss": 8.0} (from the command line)."""
    for dotted, value in overrides.items():
        if value is None:
            continue
        target: Any = settings
        *parents, name = dotted.split(".")
        for part in parents:
            target = getattr(target, part)
        if not hasattr(target, name):
            raise AttributeError(f"Unknown setting: {dotted}")
        setattr(target, name, value)


def _env_bool(environ: Mapping[str, str], key: str) -> Optional[bool]:
    """Parses a boolean environment variable.

    Returns ``True`` for ``true``/``1``/``yes``/``on`` (case-insensitive),
    ``False`` for any other value, and ``None`` when the key is absent.
    """
    raw = environ.get(key)
    if raw is None:
        return None
    return raw.strip().lower() in ("true", "1", "yes", "on")


# Environment variable → (dotted settings path, expected type).
# Every field in config/config.json can be overridden via an env var
# named TM_<SECTION>_<PARAMETER> (all caps, dots → underscores).
# Short names VT_ENABLED / VULNERS_ENABLED / TELEGRAM_ENABLED are kept
# for backward compatibility. OFFLINE is handled separately below.
_ENV_TO_SETTING: Dict[str, tuple] = {
    # Paths
    "TM_LOG_PATH": ("log_path", Path),
    "TM_OUTPUT_DIR": ("output_dir", Path),
    "TM_LOGS_DIR": ("logs_dir", Path),
    "TM_CACHE_DIR": ("cache_dir", Path),
    # General
    "TM_REPORT_FORMAT": ("report_format", str),
    "TM_WATCH_INTERVAL": ("watch_interval", float),
    "TM_ONLY_NEW_LOGS": ("only_new_logs", bool),
    # Thresholds
    "TM_ALERT_THRESHOLD": ("thresholds.alerts_per_ip", int),
    "TM_DNS_THRESHOLD": ("thresholds.dns_queries_per_ip", int),
    "TM_PORTS_PER_IP": ("thresholds.ports_per_ip", int),
    "TM_CVSS_THRESHOLD": ("thresholds.cvss", float),
    # Risk weights
    "TM_RISK_WEIGHT_CVSS": ("risk.weights.cvss", float),
    "TM_RISK_WEIGHT_VIRUSTOTAL": ("risk.weights.virustotal", float),
    "TM_RISK_WEIGHT_FREQUENCY": ("risk.weights.frequency", float),
    "TM_RISK_WEIGHT_IDS_SEVERITY": ("risk.weights.ids_severity", float),
    # Risk values
    "TM_RISK_VT_DETECTIONS_FOR_MAX": ("risk.vt_detections_for_max", float),
    "TM_RISK_EVENTS_FOR_MAX": ("risk.events_for_max", float),
    # Risk levels
    "TM_RISK_LEVEL_CRITICAL": ("risk.levels.critical", float),
    "TM_RISK_LEVEL_HIGH": ("risk.levels.high", float),
    "TM_RISK_LEVEL_MEDIUM": ("risk.levels.medium", float),
    # VirusTotal
    "TM_VT_ENABLED": ("virustotal.enabled", bool),
    "VT_ENABLED": ("virustotal.enabled", bool),  # backward compatibility
    "TM_VT_TIMEOUT": ("virustotal.timeout", float),
    "TM_VT_MAX_RETRIES": ("virustotal.max_retries", int),
    "TM_VT_RETRY_BACKOFF": ("virustotal.retry_backoff", float),
    "TM_VT_RATE_LIMIT_WAIT": ("virustotal.rate_limit_wait", float),
    "TM_VT_MIN_INTERVAL": ("virustotal.min_interval", float),
    "TM_VT_MAX_LOOKUPS": ("virustotal.max_lookups", int),
    "TM_VT_CACHE_TTL_HOURS": ("virustotal.cache_ttl_hours", float),
    # Vulners
    "TM_VULNERS_ENABLED": ("vulners.enabled", bool),
    "VULNERS_ENABLED": ("vulners.enabled", bool),  # backward compatibility
    "TM_VULNERS_TIMEOUT": ("vulners.timeout", float),
    "TM_VULNERS_MAX_RETRIES": ("vulners.max_retries", int),
    "TM_VULNERS_RETRY_BACKOFF": ("vulners.retry_backoff", float),
    "TM_VULNERS_RATE_LIMIT_WAIT": ("vulners.rate_limit_wait", float),
    "TM_VULNERS_SOFTWARE_AUDIT": ("vulners.software_audit", bool),
    "TM_VULNERS_MAX_VULNS_PER_SOFTWARE": ("vulners.max_vulns_per_software", int),
    # Telegram
    "TM_TELEGRAM_ENABLED": ("telegram.enabled", bool),
    "TELEGRAM_ENABLED": ("telegram.enabled", bool),  # backward compatibility
    "TM_TELEGRAM_TIMEOUT": ("telegram.timeout", float),
    "TM_TELEGRAM_MAX_MESSAGES": ("telegram.max_messages", int),
    "TM_TELEGRAM_MIN_INTERVAL": ("telegram.min_interval", float),
    "TM_TELEGRAM_SEND_SUMMARY": ("telegram.send_summary", bool),
    # Response
    "TM_RESPONSE_BLOCK_DURATION_HOURS": ("response.block_duration_hours", float),
    "TM_RESPONSE_BLOCK_LIVE": ("response.block_live", bool),
}


def apply_env_overrides(settings: Settings, environ: Optional[Mapping[str, str]] = None) -> None:
    """Applies all configuration overrides from environment variables.

    Reads every variable in :data:`_ENV_TO_SETTING`` plus ``OFFLINE``.
    ``OFFLINE=true`` disables all network sources and Telegram at once.
    Values are type-coerced against the current setting (see :func:`_coerce`).
    CLI overrides (applied later in :func:`load_settings`) take precedence.
    """
    env = os.environ if environ is None else environ
    overrides: Dict[str, Any] = {}

    for env_var, (dotted, _expected_type) in _ENV_TO_SETTING.items():
        raw = env.get(env_var)
        if raw is None:
            continue
        target: Any = settings
        parts = dotted.split(".")
        # Navigate to parent — dicts use key access, objects use getattr
        for part in parts[:-1]:
            if isinstance(target, dict):
                target = target[part]
            else:
                target = getattr(target, part)
        name = parts[-1]
        # Current value for type coercion
        if isinstance(target, dict):
            current = target[name]
        else:
            current = getattr(target, name)
        try:
            coerced = _coerce(raw, current)
        except (TypeError, ValueError) as exc:
            settings.warnings.append(f"Invalid env var {env_var}={raw!r} ({exc}) — skipped")
            continue
        if isinstance(target, dict):
            target[name] = coerced
        else:
            overrides[dotted] = coerced

    if overrides:
        apply_overrides(settings, overrides)

    # OFFLINE is a meta-setting: disables all network sources + Telegram
    offline = _env_bool(env, "OFFLINE")
    if offline:
        settings.virustotal.enabled = False
        settings.vulners.enabled = False
        settings.telegram.enabled = False


def validate(settings: Settings) -> None:
    """Validates value ranges; erroneous ones are replaced with defaults."""
    warn = settings.warnings.append
    defaults = Settings()

    if settings.report_format not in REPORT_FORMATS:
        warn(f"report_format={settings.report_format!r} is not supported — using 'both'")
        settings.report_format = "both"

    th, dth = settings.thresholds, defaults.thresholds
    for name in ("alerts_per_ip", "dns_queries_per_ip", "ports_per_ip"):
        if getattr(th, name) < 1:
            warn(f"thresholds.{name} must be >= 1 — using {getattr(dth, name)}")
            setattr(th, name, getattr(dth, name))
    if not 0.0 <= th.cvss <= 10.0:
        warn(f"thresholds.cvss must be in range 0–10 — using {dth.cvss}")
        th.cvss = dth.cvss

    risk, drisk = settings.risk, defaults.risk
    weights = risk.weights
    if any(weights.get(k, 0) < 0 for k in RISK_FACTORS) or sum(weights.get(k, 0) for k in RISK_FACTORS) <= 0:
        warn("risk.weights: weights must be non-negative and not all zero — using defaults")
        risk.weights = dict(drisk.weights)
    levels = risk.levels
    if not 0 <= levels["medium"] < levels["high"] < levels["critical"] <= 100:
        warn("risk.levels: need 0 <= medium < high < critical <= 100 — using defaults")
        risk.levels = dict(drisk.levels)
    for name in ("vt_detections_for_max", "events_for_max"):
        if getattr(risk, name) <= 0:
            warn(f"risk.{name} must be > 0 — using {getattr(drisk, name)}")
            setattr(risk, name, getattr(drisk, name))

    for section in (settings.virustotal, settings.vulners, settings.telegram):
        dsec = type(section)()
        for f in fields(section):
            value = getattr(section, f.name)
            if isinstance(value, (int, float)) and not isinstance(value, bool) and value < 0:
                warn(f"{type(section).__name__}.{f.name} cannot be negative — using {getattr(dsec, f.name)}")
                setattr(section, f.name, getattr(dsec, f.name))
    if settings.watch_interval <= 0:
        warn("watch_interval must be > 0 — using 5")
        settings.watch_interval = 5.0


def check_startup(settings: Settings) -> List[str]:
    """Checks preconditions before launching the pipeline.

    Returns a list of critical errors. Non-critical problems
    (missing API keys, log file) are added to
    ``settings.warnings`` so that work can continue.
    """
    errors: List[str] = []
    warn = settings.warnings.append

    # --- API keys (non-critical: corresponding sources are simply disabled) ---
    if not settings.secrets.vt_api_key:
        warn("VirusTotal API key not set (VT_API_KEY) — VirusTotal lookups disabled")
    if not settings.secrets.vulners_api_key:
        warn("Vulners API key not set (VULNERS_API_KEY) — Vulners lookups disabled")
    if not settings.secrets.telegram_bot_token:
        warn("Telegram bot token not set (TELEGRAM_BOT_TOKEN) — Telegram notifications disabled")

    # --- Log file (non-critical: the pipeline will continue working without events) ---
    log_path = settings.log_path
    if not log_path.exists():
        warn(f"Log file not found: {log_path} — analysis will run with no events")
    elif not log_path.is_file():
        warn(f"Log path is not a file: {log_path}")
    elif not os.access(log_path, os.R_OK):
        warn(f"Log file is not readable: {log_path}")

    # --- Output directory (critical: cannot write reports) ---
    out_dir = settings.output_dir
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        errors.append(f"Cannot create output directory {out_dir}: {exc}")
    else:
        if not os.access(out_dir, os.W_OK):
            errors.append(f"Output directory is not writable: {out_dir}")

    # --- Program logs directory ---
    logs_dir = settings.logs_dir
    try:
        logs_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        errors.append(f"Cannot create logs directory {logs_dir}: {exc}")
    else:
        if not os.access(logs_dir, os.W_OK):
            errors.append(f"Logs directory is not writable: {logs_dir}")

    # --- Cache directory ---
    cache_dir = settings.cache_dir
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        errors.append(f"Cannot create cache directory {cache_dir}: {exc}")
    else:
        if not os.access(cache_dir, os.W_OK):
            errors.append(f"Cache directory is not writable: {cache_dir}")

    return errors


def load_settings(
    config_path: Optional[Path] = None,
    env_path: Optional[Path] = None,
    overrides: Optional[Mapping[str, Any]] = None,
    environ: Optional[Mapping[str, str]] = None,
) -> Settings:
    """Collects settings from all sources (see module description)."""
    settings = Settings()
    settings.config_path = Path(config_path) if config_path else DEFAULT_CONFIG_PATH
    settings.env_path = Path(env_path) if env_path else DEFAULT_ENV_PATH

    if environ is None:
        try:
            load_dotenv(settings.env_path)
        except OSError as exc:
            settings.warnings.append(f"Failed to read {settings.env_path}: {exc}")
    settings.secrets = Secrets.from_env(environ)

    data = read_json_config(settings.config_path, settings.warnings)
    _apply_section(settings, data, "", settings.warnings)
    apply_env_overrides(settings, environ)
    settings.resolve_paths(PROJECT_ROOT)

    if overrides:
        apply_overrides(settings, overrides)
    validate(settings)
    return settings
