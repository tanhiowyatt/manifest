"""VirusTotal client: response parsing, 429 retries — no network."""

import requests

from conftest import FakeResponse, FakeSession, vt_payload

from threatmon.sources.virustotal import VirusTotalClient


def make_client(session, tmp_path=None, **kwargs):
    sleeps = []
    client = VirusTotalClient("k" * 64, session=session, sleep=sleeps.append, min_interval=0,
                              cache_path=(tmp_path / "vt.json") if tmp_path else None, **kwargs)
    return client, sleeps


def test_successful_lookup_is_parsed():
    client, _ = make_client(FakeSession(FakeResponse(200, vt_payload(malicious=7, suspicious=2, country="NL"))))
    rep = client.check_ip("45.155.205.233")
    assert (rep.status, rep.malicious, rep.suspicious, rep.country) == ("ok", 7, 2, "NL")


def test_429_exhausted_disables_source_and_continues():
    session = FakeSession(*[FakeResponse(429, {}) for _ in range(3)])
    client, sleeps = make_client(session, max_retries=2, rate_limit_wait=20)
    first = client.check_ip("185.220.101.47")
    second = client.check_ip("80.82.77.139")
    assert first.status == "error" and "429" in first.message
    assert second.status == "disabled"
