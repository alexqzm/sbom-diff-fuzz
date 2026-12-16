"""Адаптеры потребителей SBOM."""

from .cdx_go import CdxGo
from .cdx_python import CdxPython
from .osv_scanner import OsvScanner

ALL = {a.name: a for a in (CdxPython, CdxGo, OsvScanner)}


def make(names: list[str] | None = None, timeout: float = 60.0):
    """Создать адаптеры по именам (по умолчанию все доступные)."""
    chosen = names or list(ALL)
    out = []
    for n in chosen:
        if n not in ALL:
            raise KeyError(f"неизвестный потребитель: {n}; есть: {', '.join(ALL)}")
        a = ALL[n](timeout=timeout)
        if names or a.available():
            out.append(a)
    return out
