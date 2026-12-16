"""Адаптер cyclonedx-python-lib (официальная библиотека CycloneDX для Python)."""

from __future__ import annotations

import sys
from importlib.metadata import PackageNotFoundError, version

from ..model import Observation
from .base import Adapter, run_proc


class CdxPython(Adapter):
    name = "cdx-python"

    def available(self) -> bool:
        try:
            version("cyclonedx-python-lib")
            return True
        except PackageNotFoundError:
            return False

    def version(self) -> str:
        return "cyclonedx-python-lib " + version("cyclonedx-python-lib")

    def observe(self, path: str) -> Observation:
        pr = run_proc([sys.executable, "-m", "sbomdiff.adapters._cdx_python_runner", path],
                      self.timeout)
        return self.from_raw_harness(pr)
