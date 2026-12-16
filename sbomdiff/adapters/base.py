"""Общая часть адаптеров: запуск потребителя в отдельном процессе с тайм-аутом.

Каждый потребитель запускается в своём процессе, чтобы падение или зависание
одного не влияло на остальные и на сам фаззер.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from dataclasses import dataclass

from ..model import ACCEPTED, CRASH, REJECTED, TIMEOUT, Component, Observation

DEFAULT_TIMEOUT = 60.0


@dataclass
class ProcResult:
    returncode: int | None
    stdout: str
    stderr: str
    elapsed: float
    timed_out: bool


def run_proc(argv: list[str], timeout: float, cwd: str | None = None,
             env: dict | None = None) -> ProcResult:
    t0 = time.monotonic()
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                           cwd=cwd, env=env, errors="replace")
        return ProcResult(p.returncode, p.stdout, p.stderr, time.monotonic() - t0, False)
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        err = e.stderr.decode(errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
        return ProcResult(None, out, err, time.monotonic() - t0, True)


class Adapter:
    """Базовый адаптер. Подклассы задают ``name``, ``available()``, ``version()`` и ``observe()``."""

    name = "base"
    reports_dependencies = True
    reports_findings = False

    def __init__(self, timeout: float = DEFAULT_TIMEOUT):
        self.timeout = timeout

    def available(self) -> bool:  # pragma: no cover - переопределяется
        return True

    def version(self) -> str:  # pragma: no cover - переопределяется
        return "unknown"

    def observe(self, path: str) -> Observation:  # pragma: no cover - переопределяется
        raise NotImplementedError

    # --- общий разбор «сырого наблюдения» обвязок (формат cdx-go и cdx-python) ---
    def from_raw_harness(self, pr: ProcResult) -> Observation:
        obs = Observation(consumer=self.name, status=CRASH, elapsed=pr.elapsed,
                          reports_dependencies=self.reports_dependencies,
                          reports_findings=self.reports_findings)
        if pr.timed_out:
            obs.status = TIMEOUT
            return obs
        line = pr.stdout.strip().splitlines()[-1] if pr.stdout.strip() else ""
        try:
            raw = json.loads(line)
        except json.JSONDecodeError:
            obs.error = _tail(pr.stderr) or f"exit {pr.returncode}, no output"
            return obs
        obs.status = raw.get("status", CRASH)
        obs.error = raw.get("error")
        obs.components = [Component.from_raw(c) for c in raw.get("components") or []]
        obs.dependencies = [tuple(e) for e in raw.get("dependencies") or []]
        if obs.status not in (ACCEPTED, REJECTED, CRASH):
            obs.status = CRASH
        return obs


def _tail(s: str, n: int = 600) -> str:
    s = s.strip()
    return s[-n:]


def which(*candidates: str) -> str | None:
    for c in candidates:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    from shutil import which as _w
    for c in candidates:
        if c and os.sep not in c:
            found = _w(c)
            if found:
                return found
    return None
