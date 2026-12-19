"""Tests for the auto log generation menu mechanism (manifest.py ThreatMenu).

Hermetic: uses tmp directories, no network, fakes the log generator and the
pipeline monitor. The generation interval is compressed (0.05 s) so the 1000-log
limit is reached in a few seconds instead of ~100 minutes of real time.
"""

from __future__ import annotations

import contextlib
import io
import json
import logging
import sys
import threading
import time
from pathlib import Path
from typing import Callable

import pytest

from manifest import ThreatMenu
import manifest
from threatmon.config import Settings
from threatmon.logging_setup import setup_logging
from threatmon.utils import PROJECT_ROOT


def wait_until(condition: Callable[[], bool], timeout: float = 10.0,
               period: float = 0.05) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(period)
    return condition()


class FakeMonitor:
    """Stand-in for ThreatMonitor: run_once is a no-op counter."""

    def __init__(self, settings=None, out=None) -> None:
        self.settings = settings
        self.out = out
        self.runs = 0

    def run_once(self) -> None:
        self.runs += 1


class FakeGen:
    """Stand-in for _generate_log_events: appends ``count`` fake alert lines
    to the log file and returns ``count``."""

    def __init__(self, log_path: Path) -> None:
        self.log_path = log_path
        self.calls = 0
        self.created_total = 0
        self.counts: list[int] = []
        self.lock = threading.Lock()

    def __call__(self, count: int = 1) -> int:
        with self.lock:
            self.calls += 1
            n = max(0, int(count))
            self.created_total += n
            self.counts.append(n)
        lines = "".join(
            json.dumps({"event_type": "alert", "alert": {"signature": f"fake-{i}"}}) + "\n"
            for i in range(n)
        )
        with self.lock:
            self.log_path.write_text(
                self.log_path.read_text(encoding="utf-8") + lines, encoding="utf-8"
            )
        return n


@pytest.fixture
def menu(tmp_path, monkeypatch):
    """ThreatMenu with compressed interval, fake generator and fake monitor."""
    s = Settings()
    s.resolve_paths(PROJECT_ROOT)
    log = tmp_path / "suricata_eve.json"
    log.write_text("", encoding="utf-8")
    s.log_path = log
    s.output_dir = tmp_path / "output"
    s.logs_dir = tmp_path / "logs"
    s.cache_dir = tmp_path / "cache"
    s.auto_log_gen_interval = 0.05
    s.auto_log_gen = False
    s.virustotal.enabled = s.vulners.enabled = s.telegram.enabled = False

    m = ThreatMenu(s, out=lambda *a: None, input_fn=lambda *a: "")
    fake_gen = FakeGen(log)
    monkeypatch.setattr(m, "_generate_log_events", fake_gen)
    monkeypatch.setattr(manifest, "ThreatMonitor", FakeMonitor)
    return m, fake_gen, s


def _toggle(menu: ThreatMenu) -> None:
    menu._toggle_auto_log_gen()


# ---------------------------------------------------------------- tests

def test_off_stops_generation_and_no_new_alerts(menu):
    """Test 1: OFF — generation stops immediately and no new alerts appear."""
    m, fake_gen, s = menu
    _toggle(m)  # OFF -> ON, starts the thread
    assert wait_until(lambda: m._auto_log_gen_generated >= 10, timeout=5)
    assert m._auto_log_gen_thread is not None and m._auto_log_gen_thread.is_alive()

    _toggle(m)  # ON -> OFF
    assert not m.settings.auto_log_gen
    assert m._auto_log_gen_thread is None or not m._auto_log_gen_thread.is_alive()

    calls_before = fake_gen.calls
    time.sleep(0.2)  # several intervals would have passed if still running
    assert fake_gen.calls == calls_before, "alerts were generated after OFF"

    state = json.loads(m._auto_log_state_path().read_text(encoding="utf-8"))
    assert state["enabled"] is False


def test_three_alerts_per_batch_and_stop_at_exactly_1000(menu):
    """Test 2: exactly 10 alerts per tick, stops exactly at 1000, never exceeds."""
    m, fake_gen, s = menu
    _toggle(m)  # ON
    assert wait_until(lambda: m._auto_log_gen_generated >= 1000, timeout=30)

    # Thread finished, flag off, persisted counter is exactly 1000.
    assert not m._auto_log_gen_thread.is_alive()
    assert not m.settings.auto_log_gen
    state = json.loads(m._auto_log_state_path().read_text(encoding="utf-8"))
    assert state["enabled"] is False
    assert state["generated"] == 1000

    # Log file gained exactly 1000 alert lines (started empty).
    log_lines = s.log_path.read_text(encoding="utf-8").splitlines()
    assert len(log_lines) == 1000, f"expected 1000 log lines, got {len(log_lines)}"

    # Every batch asked for 10 (1000 = 100*10, no remainder).
    assert len(fake_gen.counts) == 100, fake_gen.counts
    assert all(c == 10 for c in fake_gen.counts), fake_gen.counts


def test_no_duplicate_thread_on_repeat_on(menu):
    """Test 3: repeating ON while a thread is alive does not start a second one."""
    m, fake_gen, s = menu
    _toggle(m)  # ON
    assert wait_until(lambda: m._auto_log_gen_thread is not None
                      and m._auto_log_gen_thread.is_alive(), timeout=5)
    first_thread = m._auto_log_gen_thread

    # Simulate a re-attempt to start while the thread is alive (memory says off,
    # thread still alive): the guard must keep the single existing thread.
    m.settings.auto_log_gen = False
    m._auto_log_gen_generated = 5  # below the limit
    _toggle(m)
    assert m._auto_log_gen_thread is first_thread
    assert first_thread.is_alive()

    _toggle(m)  # proper OFF
    assert not first_thread.is_alive()


def test_persisted_counter_resume_without_duplication(menu, tmp_path):
    """Test 4: counter persists across restart; resume continues toward 1000,
    then refuses to restart once the limit is reached."""
    m, fake_gen, s = menu

    # Pre-create state file with 700 already generated.
    state_path = m._auto_log_state_path()
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(
        json.dumps({"enabled": False, "generated": 700}, indent=2),
        encoding="utf-8",
    )

    _toggle(m)  # ON, resumes from 700
    assert wait_until(lambda: m._auto_log_gen_generated >= 1000, timeout=30)

    assert not m._auto_log_gen_thread.is_alive()
    assert not m.settings.auto_log_gen
    state = json.loads(state_path.read_text(encoding="utf-8"))
    assert state["generated"] == 1000
    assert state["enabled"] is False

    # Log file gained exactly the 300 new alerts (started empty).
    log_lines = s.log_path.read_text(encoding="utf-8").splitlines()
    assert len(log_lines) == 300, f"expected 300 new log lines, got {len(log_lines)}"

    # Restart / re-toggle ON: limit already reached, must not start again.
    thread_before = m._auto_log_gen_thread
    _toggle(m)
    assert not m.settings.auto_log_gen
    assert m._auto_log_gen_thread is thread_before  # no new thread


def test_counter_preserved_across_off_on(menu):
    """Test 5-ish: switching OFF and back ON preserves the generated counter
    (no reset, no uncontrolled duplication)."""
    m, fake_gen, s = menu
    _toggle(m)  # ON
    assert wait_until(lambda: m._auto_log_gen_generated >= 20, timeout=5)
    _toggle(m)  # OFF
    first = m._auto_log_gen_generated
    assert first >= 20

    _toggle(m)  # ON again — counter must continue, not reset
    assert m._auto_log_gen_generated == first
    assert wait_until(lambda: m._auto_log_gen_generated >= 30, timeout=5)
    _toggle(m)  # OFF


def test_state_file_matches_memory_after_every_toggle(menu):
    m, fake_gen, s = menu
    _toggle(m)  # ON
    assert m.settings.auto_log_gen is True
    assert json.loads(m._auto_log_state_path().read_text(encoding="utf-8"))["enabled"] is True
    assert m._auto_log_state() == "ON"

    _toggle(m)  # OFF
    assert m.settings.auto_log_gen is False
    assert json.loads(m._auto_log_state_path().read_text(encoding="utf-8"))["enabled"] is False
    assert m._auto_log_state() == "OFF"


# ---------------------------------------------------------------- console silencing

class _LoggingFakeMonitor:
    """Stand-in for ThreatMonitor whose run_once logs exactly what the real
    pipeline logs to the console (``Chart saved``, ``[Suricata] ... events``).

    ``runs`` is a class attribute so the tick count survives ``stop()`` nulling
    ``_auto_log_gen_monitor`` after the menu closes.
    """

    runs: int = 0

    def __init__(self, settings=None, out=None) -> None:
        pass

    def run_once(self) -> None:
        type(self).runs += 1
        pipeline = logging.getLogger("threatmon.pipeline")
        pipeline.info("Chart saved: /tmp/fake/threats_chart.png")
        pipeline.info("[Suricata] data/sample_logs/suricata_eve.json: events — 10")


def _quit_after_ticks(m: ThreatMenu, runs: int = 3, timeout: float = 5.0) -> Callable[[], str]:
    """Fake ``_read_key``: lets the background auto-log-gen thread tick at least
    ``runs`` times, then quits the menu."""

    def fake() -> str:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if m._auto_log_gen_monitor is not None and m._auto_log_gen_monitor.runs >= runs:
                break
            time.sleep(0.05)
        return "q"

    return fake


def test_menu_silences_console_keeps_file_logging(tmp_path):
    """_silence_console_logging detaches terminal-writing handlers but keeps
    the file handler attached, and swallows everything else via NullHandler."""
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir()
    s = Settings()
    s.resolve_paths(PROJECT_ROOT)
    s.logs_dir = logs_dir
    s.auto_log_gen = False
    m = ThreatMenu(s)

    setup_logging(s.logs_dir)
    root = logging.getLogger()
    assert any(
        isinstance(h, logging.StreamHandler) and getattr(h, "stream", None) is sys.stdout
        for h in root.handlers
    ), "console handler must be present before silencing"

    m._silence_console_logging()

    assert not any(
        isinstance(h, logging.StreamHandler)
        and getattr(h, "stream", None) in (sys.stdout, sys.stderr)
        for h in root.handlers
    ), "terminal handlers must be detached while the menu is open"
    assert any(isinstance(h, logging.handlers.RotatingFileHandler) for h in root.handlers), (
        "file handler must stay attached — file logging keeps working"
    )
    assert any(isinstance(h, logging.NullHandler) for h in root.handlers), (
        "swallow handler must prevent lastResort leaks to stderr"
    )

    swallow = m._swallow_handler  # the NullHandler we attached while the menu was open
    m._restore_console_logging()
    assert any(
        isinstance(h, logging.StreamHandler) and getattr(h, "stream", None) is sys.stdout
        for h in root.handlers
    ), "console handler must be restored after the menu closes"
    # Our specific swallow handler must have been removed. Note: pytest leaves its
    # own _LiveLoggingNullHandler (a NullHandler subclass) on root, so we assert on
    # our handler instance rather than on "any NullHandler".
    assert swallow is not None
    assert swallow not in root.handlers, "our swallow handler must be removed on restore"
    assert m._swallow_handler is None


def test_menu_screen_stays_clean_while_auto_log_gen_runs(tmp_path, monkeypatch):
    """While the menu is open, console logging from the background auto log
    generation thread must not print on screen; file logging keeps working."""
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir()
    output_dir = tmp_path / "output"
    screen = io.StringIO()

    s = Settings()
    s.resolve_paths(PROJECT_ROOT)
    s.log_path = tmp_path / "suricata_eve.json"
    s.log_path.write_text("", encoding="utf-8")
    s.output_dir = output_dir
    s.logs_dir = logs_dir
    s.cache_dir = tmp_path / "cache"
    s.auto_log_gen = True
    s.auto_log_gen_interval = 0.05
    s.virustotal.enabled = s.vulners.enabled = s.telegram.enabled = False

    setup_logging(s.logs_dir, stream=screen)
    monkeypatch.setattr(manifest, "ThreatMonitor", _LoggingFakeMonitor)
    _LoggingFakeMonitor.runs = 0

    m = ThreatMenu(s, out=print, input_fn=lambda *a: "")
    # Stub the real generator, which shells out to tools/generate_suricata_logs.py
    monkeypatch.setattr(m, "_generate_log_events", lambda count=1: 1)
    monkeypatch.setattr(m, "_read_key", _quit_after_ticks(m, runs=3))

    with contextlib.redirect_stdout(screen):
        m.run()

    text = screen.getvalue()
    assert "Chart saved" not in text, f"pipeline logs leaked onto the menu:\n{text}"
    assert "[Suricata]" not in text, f"pipeline logs leaked onto the menu:\n{text}"
    assert _LoggingFakeMonitor.runs >= 3, (
        "the background thread must have ticked during the menu for the test to be meaningful"
    )

    # File logging stayed alive during the menu — the run records landed in the log file.
    log_file = logs_dir / "threat_monitor.log"
    assert log_file.exists()
    log_text = log_file.read_text(encoding="utf-8", errors="replace")
    assert "Chart saved" in log_text or "[Suricata]" in log_text
