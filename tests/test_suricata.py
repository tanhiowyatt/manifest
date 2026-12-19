"""Suricata log loading: normal file, missing, corrupted."""

import json

from conftest import SAMPLE_LOG, write_lines

from threatmon.sources.suricata import load_eve_log


def test_sample_log_loads_completely():
    result = load_eve_log(SAMPLE_LOG)
    assert result.status == "ok"
    assert len(result.events) > 0
    assert result.bad_lines == 0


def test_missing_file_is_reported_not_raised(tmp_path):
    result = load_eve_log(tmp_path / "no_such_file.json")
    assert result.status == "missing"
    assert result.events == []
    assert "not found" in result.message


def test_corrupted_lines_are_skipped(tmp_path):
    good = json.dumps({"event_type": "alert", "src_ip": "1.2.3.4"})
    path = write_lines(tmp_path / "eve.json", [good, '{"event_type": "dns", "src_ip": ', "garbage", good])
    result = load_eve_log(path)
    assert result.status == "partial"
    assert len(result.events) == 2
    assert result.bad_lines == 2
