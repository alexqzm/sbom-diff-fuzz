"""Нормализованная модель наблюдения: что потребитель «понял» из SBOM-документа.

Каждый адаптер возвращает ``Observation``. Оракул сравнивает наблюдения разных
потребителей на одном документе, а не их сырой вывод.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from .purl import component_keys

# Вердикт потребителя на документе.
ACCEPTED = "accepted"   # документ прочитан
REJECTED = "rejected"   # документ отклонён штатной ошибкой разбора или проверки
CRASH = "crash"         # падение, паника, непредусмотренное исключение
TIMEOUT = "timeout"     # потребитель не уложился в отведённое время
STATUSES = (ACCEPTED, REJECTED, CRASH, TIMEOUT)


@dataclass(frozen=True)
class Component:
    strict: str          # канонический purl целиком (или nopurl:/badpurl:)
    loose: str           # тип/пространство/имя@версия
    raw_purl: str | None
    name: str | None
    version: str | None
    bom_ref: str | None = None
    hashes: tuple[tuple[str, str], ...] = ()
    depth: int = 0

    @classmethod
    def from_raw(cls, d: dict) -> "Component":
        strict, loose = component_keys(d.get("purl"), d.get("name"), d.get("version"),
                                       d.get("group"))
        hashes = tuple(sorted((str(a).upper(), str(v).lower())
                              for a, v in (d.get("hashes") or [])))
        return cls(strict=strict, loose=loose, raw_purl=d.get("purl") or None,
                   name=d.get("name"), version=d.get("version"),
                   bom_ref=d.get("bom_ref") or None, hashes=hashes,
                   depth=int(d.get("depth") or 0))


@dataclass
class Observation:
    consumer: str
    status: str
    error: str | None = None
    components: list[Component] = field(default_factory=list)
    # Рёбра зависимостей в виде пар bom-ref (как их вернул потребитель).
    dependencies: list[tuple[str, str]] = field(default_factory=list)
    # Находки сканеров: пары (loose-ключ компонента, идентификатор уязвимости).
    findings: set[tuple[str, str]] = field(default_factory=set)
    elapsed: float = 0.0
    # Предупреждения, не меняющие вердикт (например, нет локальной базы уязвимостей).
    notes: list[str] = field(default_factory=list)
    # Умеет ли потребитель сообщать о связях и уязвимостях (иначе их не сравниваем).
    reports_dependencies: bool = True
    reports_findings: bool = False

    def strict_multiset(self) -> Counter:
        return Counter(c.strict for c in self.components)

    def loose_set(self) -> set[str]:
        return {c.loose for c in self.components}

    def dependency_edges(self) -> set[tuple[str, str]]:
        """Рёбра, переведённые из bom-ref в loose-ключи компонентов.
        Ссылка, которой нет среди компонентов, остаётся как ``ref:<значение>``."""
        by_ref = {c.bom_ref: c.loose for c in self.components if c.bom_ref}
        return {(by_ref.get(a, f"ref:{a}"), by_ref.get(b, f"ref:{b}"))
                for a, b in self.dependencies}

    def to_json(self) -> dict:
        return {
            "consumer": self.consumer,
            "status": self.status,
            "error": self.error,
            "elapsed": round(self.elapsed, 3),
            "notes": self.notes,
            "components": sorted(c.strict for c in self.components),
            "dependencies": sorted(list(e) for e in self.dependency_edges())
            if self.reports_dependencies else None,
            "findings": sorted(list(f) for f in self.findings)
            if self.reports_findings else None,
        }
