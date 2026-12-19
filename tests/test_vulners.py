"""Vulners client: CVSS by CVE — no network."""

from conftest import FakeResponse, FakeSession

from threatmon.sources.vulners import VulnersClient, extract_cvss


def make_client(*responses, **kwargs):
    sleeps = []
    client = VulnersClient("v" * 64, session=FakeSession(*responses), sleep=sleeps.append, **kwargs)
    return client, sleeps


def test_cvss_v3_is_preferred_over_legacy_score():
    doc = {"cvss": {"score": 6.5}, "cvss3": {"cvssV3": {"baseScore": 8.8}}, "cvss2": {"cvssV2": {"baseScore": 6.5}}}
    assert extract_cvss([doc]) == 8.8
