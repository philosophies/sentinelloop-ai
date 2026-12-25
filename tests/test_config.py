from __future__ import annotations

from pathlib import Path

import pytest

from sentinelloop.config import ConfigError, default_config_text, load_config, parse_config


def test_defaults_match_the_example_file(tmp_path: Path) -> None:
    path = tmp_path / "sentinelloop.yaml"
    path.write_text(default_config_text(), encoding="utf-8")
    assert load_config(path) == parse_config({})


def test_tiers_unlock_features() -> None:
    standard = parse_config({}).capabilities
    enterprise = parse_config({"tier": "enterprise_hub", "vision": {"enabled": True}}).capabilities
    assert not any(vars(standard).values()) and all(vars(enterprise).values())


@pytest.mark.parametrize("value", [0, 1, 2])
def test_three_passes_is_the_minimum(value: int) -> None:
    assert parse_config({"stability": {"required_clean_passes": value}}).stability.required_clean_passes == 3


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({"tier": "gold"}, "tier: expected one of standard, enterprise_hub"),
        ({"llm": {"modle": "x"}}, "Unknown setting: llm.modle"),
        ({"hub": {"port": "abc"}}, "hub.port: expected int"),
        ({"hub": {"port": True}}, "hub.port: expected int"),
        ({"guardrails": {"extra_denylist": ["("]}}, "not a valid regular expression"),
        ({"project": {"checks": "pytest"}}, "project.checks: expected a list"),
        ({"playbooks": {"x": {"title": "t", "os": "linux", "rules": [{"match": "a", "root_cause": "b", "remediation": "c"}]}}},
         "unknown remediation"),
    ],
)  # fmt: skip
def test_mistakes_are_named(data: dict, message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        parse_config(data)


def test_a_custom_playbook_joins_the_shipped_ones() -> None:
    config = parse_config({"playbooks": {"mine": {"title": "Mine", "os": "linux"}}})
    assert "mine" in config.playbooks and "linux_web_502_proxy" in config.playbooks


def test_bad_files_are_explained(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="Cannot read"):
        load_config(tmp_path / "missing.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("a: [", encoding="utf-8")
    with pytest.raises(ConfigError, match="not valid YAML"):
        load_config(bad)
