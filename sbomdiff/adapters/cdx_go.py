"""Адаптер cyclonedx-go (официальная библиотека CycloneDX для Go).

Обвязка собирается из ``harness/cdx-go`` скриптом ``scripts/build_harnesses.sh``
в ``bin/cdx-go``. Паника Go даёт ненулевой код без JSON на выходе и
классифицируется как падение.
"""

from __future__ import annotations

import os

from ..model import Observation
from .base import Adapter, run_proc, which

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class CdxGo(Adapter):
    name = "cdx-go"

    def _bin(self) -> str | None:
        return which(os.environ.get("SBOMDIFF_CDX_GO", ""),
                     os.path.join(_ROOT, "bin", "cdx-go"), "cdx-go")

    def available(self) -> bool:
        return self._bin() is not None

    def version(self) -> str:
        pr = run_proc([self._bin(), "--version"], 10)
        return "cyclonedx-go " + pr.stdout.strip()

    def observe(self, path: str) -> Observation:
        pr = run_proc([self._bin(), path], self.timeout)
        return self.from_raw_harness(pr)
