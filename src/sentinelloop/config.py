"""Typed configuration: packaged defaults, overlaid by the user's YAML file."""

from __future__ import annotations

import dataclasses
import re
import types
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any, Literal, Union, get_args, get_origin, get_type_hints

import yaml

from sentinelloop.watch.catalog import SERVICES

DEFAULT_CONFIG_NAMES = ("sentinelloop.yaml", "config.yaml")
MIN_CLEAN_PASSES = 3


class ConfigError(ValueError):
    """The configuration file is missing, malformed, or has an unknown key."""


@dataclass
class LLMConfig:
    provider: Literal["ollama", "lmstudio"] = "ollama"
    base_url: str = "http://127.0.0.1:11434"
    model: str = "qwen2.5-coder:14b"
    temperature: float = 0.1
    context_tokens: int = 16384
    timeout_seconds: float = 300
    allow_public_endpoint: bool = False


@dataclass
class EmbeddingConfig:
    enabled: bool = True
    model: str = "nomic-embed-text"
    min_similarity: float = 0.80
    min_similarity_tfidf: float = 0.35


@dataclass
class VisionConfig:
    enabled: bool = False
    model: str = "qwen2.5vl:7b"


@dataclass
class IntelConfig:
    enabled: bool = False
    cache_path: str = ".sentinelloop_intel.sqlite"
    cache_ttl_hours: float = 24
    timeout_seconds: float = 10
    private_packages: list[str] = field(default_factory=list)


@dataclass
class WatchConfig:
    enabled: bool = False
    collect_apps: bool = False
    services: list[str] = field(default_factory=list)


@dataclass
class StabilityConfig:
    required_clean_passes: int = MIN_CLEAN_PASSES
    pass_interval_seconds: float = 5
    max_fix_attempts: int = 3
    max_iterations: int = 25


@dataclass
class SandboxConfig:
    backend: Literal["auto", "docker", "workspace"] = "auto"
    image: str = ""
    memory: str = "1g"
    cpus: str = "1.0"
    timeout_seconds: float = 600


@dataclass
class GuardrailConfig:
    extra_denylist: list[str] = field(default_factory=list)


@dataclass
class HubConfig:
    host: str = "127.0.0.1"
    port: int = 8787
    public_url: str = ""
    tls_cert: str = ""
    tls_key: str = ""
    max_parallel_jobs: int = 8
    max_photo_bytes: int = 6_000_000
    portal_tickets_per_minute: int = 6


@dataclass
class AgentConfig:
    hub_url: str = ""
    telemetry_interval_seconds: float = 30
    read_only: bool = False
    share_app_list: bool = True


@dataclass
class CheckSpec:
    name: str
    command: str
    timeout_seconds: float = 600


@dataclass
class WebTarget:
    name: str
    url: str
    explore_pages: int = 1
    allow_form_fuzz: bool = False
    steps: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class SerialTarget:
    port: str
    baud: int = 115200
    seconds: float = 10


@dataclass
class ProjectConfig:
    checks: list[CheckSpec] = field(default_factory=list)
    web_targets: list[WebTarget] = field(default_factory=list)
    fuzz_targets: list[str] = field(default_factory=list)
    serial_ports: list[SerialTarget] = field(default_factory=list)
    android: bool = False
    ios: bool = False
    harden_tests: bool = False
    max_hardening_tests: int = 3


@dataclass
class RemoteHost:
    transport: Literal["ssh", "winrm"]
    address: str
    user: str = ""
    port: int = 0
    os: Literal["linux", "windows"] = "linux"


@dataclass
class PlaybookRule:
    match: str
    root_cause: str
    remediation: str = ""


@dataclass
class HealthCheck:
    command: str
    expect: str = ""
    reject: str = ""


@dataclass
class Remediation:
    description: str
    command: str
    end_user_approvable: bool = False
    # When `container` is set, `command` runs inside that Docker container, and
    # enterprise_hub first replays it in a clone checked with `container_checks`.
    container: str = ""
    container_checks: list[HealthCheck] = field(default_factory=list)


@dataclass
class Playbook:
    title: str
    os: Literal["linux", "windows"]
    symptoms: list[str] = field(default_factory=list)
    keywords: list[str] = field(default_factory=list)
    params: dict[str, str] = field(default_factory=dict)
    diagnostics: list[str] = field(default_factory=list)
    rules: list[PlaybookRule] = field(default_factory=list)
    remediations: dict[str, Remediation] = field(default_factory=dict)
    health_checks: list[HealthCheck] = field(default_factory=list)


@dataclass(frozen=True)
class Capabilities:
    """Features unlocked by the configured tier."""

    sandbox_replay: bool
    parallel_fleet: bool
    semantic_recall: bool
    vision: bool


@dataclass
class Config:
    tier: Literal["standard", "enterprise_hub"] = "standard"
    state_dir: str = ".sentinelloop"
    llm: LLMConfig = field(default_factory=LLMConfig)
    embeddings: EmbeddingConfig = field(default_factory=EmbeddingConfig)
    vision: VisionConfig = field(default_factory=VisionConfig)
    online_intel: IntelConfig = field(default_factory=IntelConfig)
    watch: WatchConfig = field(default_factory=WatchConfig)
    stability: StabilityConfig = field(default_factory=StabilityConfig)
    sandbox: SandboxConfig = field(default_factory=SandboxConfig)
    guardrails: GuardrailConfig = field(default_factory=GuardrailConfig)
    hub: HubConfig = field(default_factory=HubConfig)
    agent: AgentConfig = field(default_factory=AgentConfig)
    project: ProjectConfig = field(default_factory=ProjectConfig)
    hub_projects: dict[str, str] = field(default_factory=dict)
    remote_hosts: dict[str, RemoteHost] = field(default_factory=dict)
    playbooks: dict[str, Playbook] = field(default_factory=dict)

    @property
    def capabilities(self) -> Capabilities:
        enterprise = self.tier == "enterprise_hub"
        return Capabilities(
            sandbox_replay=enterprise,
            parallel_fleet=enterprise,
            semantic_recall=enterprise,
            vision=enterprise and self.vision.enabled,
        )


def _describe(expected: Any) -> str:
    return getattr(expected, "__name__", str(expected))


def _convert(expected: Any, value: Any, where: str) -> Any:
    origin = get_origin(expected)
    if expected is Any:
        return value
    if origin is Literal:
        if value not in get_args(expected):
            options = ", ".join(map(str, get_args(expected)))
            raise ConfigError(f"{where}: expected one of {options}; got {value!r}")
        return value
    if origin in (Union, types.UnionType):
        for option in get_args(expected):
            if option is type(None) and value is None:
                return None
            if option is not type(None):
                return _convert(option, value, where)
    if origin is list:
        if not isinstance(value, list):
            raise ConfigError(f"{where}: expected a list; got {type(value).__name__}")
        (item_type,) = get_args(expected)
        return [_convert(item_type, item, f"{where}[{i}]") for i, item in enumerate(value)]
    if origin is dict:
        if not isinstance(value, dict):
            raise ConfigError(f"{where}: expected a mapping; got {type(value).__name__}")
        _, value_type = get_args(expected)
        return {str(k): _convert(value_type, v, f"{where}.{k}") for k, v in value.items()}
    if dataclasses.is_dataclass(expected):
        return _build(expected, value, where)
    if expected is float and isinstance(value, int) and not isinstance(value, bool):
        return float(value)
    if expected is str and isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    if not isinstance(value, expected) or (expected is int and isinstance(value, bool)):
        raise ConfigError(f"{where}: expected {_describe(expected)}; got {value!r}")
    return value


def _build(cls: Any, data: Any, where: str) -> Any:
    if not isinstance(data, dict):
        raise ConfigError(f"{where or 'config'}: expected a mapping; got {type(data).__name__}")
    hints = get_type_hints(cls)
    prefix = f"{where}." if where else ""
    unknown = sorted(set(map(str, data)) - set(hints))
    if unknown:
        raise ConfigError(f"Unknown setting: {prefix}{unknown[0]}")
    values = {key: _convert(hints[key], value, f"{prefix}{key}") for key, value in data.items()}
    try:
        return cls(**values)
    except TypeError as exc:
        raise ConfigError(f"{where or 'config'}: {exc}") from exc


def _merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merge(merged[key], value)
        elif value is not None:
            merged[key] = value
    return merged


def read_packaged_text(package_dir: str, name: str, source_relative: str) -> str:
    """Read a data file from the installed package, or from a source checkout."""
    packaged = resources.files("sentinelloop") / package_dir / name
    if packaged.is_file():
        return packaged.read_text(encoding="utf-8")
    source = Path(__file__).resolve().parents[2] / source_relative
    if source.is_file():
        return source.read_text(encoding="utf-8")
    raise ConfigError(f"Packaged file {name} is missing. Reinstall SentinelLoop.")


def default_config_text() -> str:
    """Return the annotated example configuration."""
    return read_packaged_text("_data", "config.example.yaml", "config.example.yaml")


def find_config_file(start: Path | None = None) -> Path | None:
    """Look for a config file in the working directory, then the user's config folder."""
    folder = start or Path.cwd()
    candidates = [folder / name for name in DEFAULT_CONFIG_NAMES]
    candidates.append(Path.home() / ".config" / "sentinelloop" / "config.yaml")
    return next((path for path in candidates if path.is_file()), None)


def _check_pattern(pattern: str, where: str) -> None:
    try:
        re.compile(pattern)
    except re.error as exc:
        raise ConfigError(f"{where}: {pattern!r} is not a valid regular expression: {exc}") from exc


def parse_config(data: dict[str, Any]) -> Config:
    """Validate a mapping, on top of the packaged defaults."""
    defaults = yaml.safe_load(default_config_text())
    config: Config = _build(Config, _merge(defaults, data), "")
    config.stability.required_clean_passes = max(MIN_CLEAN_PASSES, config.stability.required_clean_passes)
    for pattern in config.guardrails.extra_denylist:
        _check_pattern(pattern, "guardrails.extra_denylist")
    for service in config.watch.services:
        if service not in SERVICES:
            raise ConfigError(f"watch.services: {service!r} is not one of {', '.join(sorted(SERVICES))}")
    for name, playbook in config.playbooks.items():
        for pattern in [r.match for r in playbook.rules] + [
            p for c in playbook.health_checks for p in (c.expect, c.reject)
        ]:
            _check_pattern(pattern, f"playbooks.{name}")
        for rule in playbook.rules:
            if rule.remediation and rule.remediation not in playbook.remediations:
                raise ConfigError(f"playbooks.{name}: rule refers to unknown remediation {rule.remediation!r}")
    return config


def load_config(path: Path | str | None = None) -> Config:
    """Load the given file, or the first one found, or the defaults."""
    chosen = Path(path) if path else find_config_file()
    if chosen is None:
        return parse_config({})
    try:
        data = yaml.safe_load(chosen.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"Cannot read {chosen}: {exc.strerror}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"{chosen} is not valid YAML: {exc}") from exc
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigError(f"{chosen} must contain a mapping at the top level")
    return parse_config(data)
