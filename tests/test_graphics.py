"""Graphics: theme tokens, cache, analytics render."""

from pathlib import Path

import matplotlib

matplotlib.use("Agg")

from threatmon import theme
from threatmon.graphics import GraphicsCache, cached_render, generate_threat_chart


def test_theme_tokens():
    assert theme.BG == "#101820"
    assert theme.CRITICAL == "#FF5D62"
    assert theme.LEVEL_ORDER == ["critical", "high", "medium", "low"]


def test_cache_key_deterministic():
    a = GraphicsCache.key_for("kind", {"x": 1})
    b = GraphicsCache.key_for("kind", {"x": 1})
    c = GraphicsCache.key_for("kind", {"x": 2})
    assert a == b
    assert a != c
    assert len(a) == 64


def test_cache_hit_and_miss(tmp_path: Path):
    cache = GraphicsCache(tmp_path)
    calls = {"n": 0}

    def render(path: Path) -> None:
        calls["n"] += 1
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_bytes(b"PNG-FAKE")

    out = tmp_path / "charts" / "a.png"
    cached_render(cache, "kind", {"v": 1}, out, render)
    cached_render(cache, "kind", {"v": 1}, out, render)
    assert calls["n"] == 1
