"""Метаморфные преобразования CycloneDX-документа.

Каждое преобразование T по замыслу не меняет смысла документа: тот же набор
компонентов с теми же идентификаторами. Поэтому сканер должен выдать на D и T(D)
одинаковые находки. Если находки различаются, это расхождение класса META: его
можно использовать, чтобы скрыть уязвимый компонент, не меняя смысла SBOM.

Преобразования этапа 1:

* ``canon-purl``   — каждый purl заменяется его канонической записью (регистр,
  кодирование, порядок квалификаторов по спецификации purl);
* ``sync-version`` — поле ``version`` приводится к версии из purl. Спецификация
  CycloneDX не говорит, какое из двух полей главнее, поэтому расхождение здесь
  относится к неоднозначности стандарта;
* ``sync-name``    — поля ``name`` и ``group`` приводятся к имени и пространству
  имён из purl (та же неоднозначность, что и для версии);
* ``flatten``      — вложенные ``components`` переносятся в плоский список верхнего
  уровня (bom-ref и связи сохраняются).
"""

from __future__ import annotations

import copy

from packageurl import PackageURL

from .purl import PurlError, canonicalize


def _walk(components, fn):
    for c in components or []:
        if isinstance(c, dict):
            fn(c)
            _walk(c.get("components"), fn)


def canon_purl(doc: dict) -> dict:
    d = copy.deepcopy(doc)

    def fix(c):
        p = c.get("purl")
        if isinstance(p, str) and p:
            try:
                c["purl"] = canonicalize(p).strict
            except PurlError:
                pass
    _walk(d.get("components"), fix)
    return d


def sync_version(doc: dict) -> dict:
    d = copy.deepcopy(doc)

    def fix(c):
        p = c.get("purl")
        if isinstance(p, str) and p:
            try:
                v = PackageURL.from_string(p).version
            except Exception:  # noqa: BLE001
                return
            if v:
                c["version"] = v
    _walk(d.get("components"), fix)
    return d


def sync_name(doc: dict) -> dict:
    d = copy.deepcopy(doc)

    def fix(c):
        p = c.get("purl")
        if isinstance(p, str) and p:
            try:
                pu = PackageURL.from_string(p)
            except Exception:  # noqa: BLE001
                return
            if pu.name:
                c["name"] = pu.name
            if pu.namespace and "group" in c:
                c["group"] = pu.namespace
    _walk(d.get("components"), fix)
    return d


def flatten(doc: dict) -> dict:
    d = copy.deepcopy(doc)
    flat: list = []

    def take(cs):
        for c in cs or []:
            if not isinstance(c, dict):
                flat.append(c)
                continue
            kids = c.pop("components", None)
            flat.append(c)
            take(kids)
    if isinstance(d.get("components"), list):
        take(d["components"])
        d["components"] = flat
    return d


TRANSFORMS = {"canon-purl": canon_purl, "sync-version": sync_version, "sync-name": sync_name,
              "flatten": flatten}
