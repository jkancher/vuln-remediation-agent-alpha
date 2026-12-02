"""Behavioural tests for sample_app. These must stay green before and after patching."""
import pytest
import yaml

from sample_app.app import DEFAULTS, get_setting, load_config, merged_config


def test_load_config_parses_mapping():
    assert load_config("workers: 4\nregion: eu-west-1\n") == {"workers": 4, "region": "eu-west-1"}


def test_load_config_empty_document_returns_empty_dict():
    assert load_config("") == {}


def test_load_config_rejects_non_mapping_root():
    with pytest.raises(ValueError):
        load_config("- just\n- a\n- list\n")


def test_merged_config_overlays_defaults():
    cfg = merged_config("debug: true\n")
    assert cfg["debug"] is True
    assert cfg["workers"] == DEFAULTS["workers"]


def test_get_setting_falls_back_to_default():
    assert get_setting("{}", "missing", default="fallback") == "fallback"
    assert get_setting("{}", "region") == DEFAULTS["region"]


@pytest.mark.xfail(
    reason="CVE-2020-14343: unsafe yaml.load resolves python/* tags. Remove this marker once patched.",
    strict=False,
)
def test_load_config_refuses_python_tags():
    """Security regression test: arbitrary Python objects must never be constructed."""
    with pytest.raises(yaml.YAMLError):
        load_config("cmd: !!python/name:os.system\n")
