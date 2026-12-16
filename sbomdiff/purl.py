"""Каноническая нормализация Package URL (purl).

Потребители SBOM по-разному записывают один и тот же purl: регистр, кодирование,
порядок квалификаторов. Чтобы отличать существенные расхождения от разницы в
записи, все purl приводятся к двум ключам:

* ``strict`` — полная каноническая строка (тип, пространство имён, имя, версия,
  квалификаторы, подпуть) по правилам спецификации purl;
* ``loose`` — только ``тип/пространство/имя@версия``. По нему сравниваются
  сканеры уязвимостей, которые квалификаторы обычно игнорируют.

Правила нормализации имён для конкретных типов взяты из спецификации purl
(https://github.com/package-url/purl-spec, PURL-TYPES.rst).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from packageurl import PackageURL

# Типы, у которых пространство имён и имя нечувствительны к регистру.
_LOWERCASE_NS_NAME = {"npm", "github", "bitbucket", "composer", "pypi"}
# Типы, у которых только имя приводится к нижнему регистру (пространство имён нет).
_LOWERCASE_NAME_ONLY: set[str] = set()


@dataclass(frozen=True)
class CanonicalPurl:
    strict: str
    loose: str
    type: str


class PurlError(ValueError):
    """purl нельзя разобрать."""


def _norm_pypi_name(name: str) -> str:
    # PEP 503: регистр не важен, последовательности [-_.] эквивалентны.
    return re.sub(r"[-_.]+", "-", name).lower()


def canonicalize(purl: str) -> CanonicalPurl:
    """Привести purl к каноническому виду. Бросает PurlError, если разбор невозможен."""
    try:
        p = PackageURL.from_string(purl.strip())
    except Exception as exc:  # packageurl бросает ValueError и иногда другие типы
        raise PurlError(f"{type(exc).__name__}: {exc}") from exc

    ptype = (p.type or "").lower()
    namespace = p.namespace or None
    name = p.name or ""

    if ptype == "pypi":
        name = _norm_pypi_name(name)
        namespace = None
    elif ptype in _LOWERCASE_NS_NAME:
        name = name.lower()
        namespace = namespace.lower() if namespace else None
    elif ptype in _LOWERCASE_NAME_ONLY:
        name = name.lower()

    qualifiers = {}
    if isinstance(p.qualifiers, dict):
        for k, v in p.qualifiers.items():
            if v is None or v == "":
                continue
            qualifiers[k.lower()] = v
    subpath = (p.subpath or "").strip("/") or None

    strict = PackageURL(type=ptype, namespace=namespace, name=name, version=p.version,
                        qualifiers=dict(sorted(qualifiers.items())) or None,
                        subpath=subpath).to_string()
    loose = PackageURL(type=ptype, namespace=namespace, name=name,
                       version=p.version).to_string()
    return CanonicalPurl(strict=strict, loose=loose, type=ptype)


def component_keys(purl: str | None, name: str | None, version: str | None,
                   group: str | None = None) -> tuple[str, str]:
    """Ключи (strict, loose) компонента. Без purl используется ``nopurl:группа/имя@версия``;
    неразбираемый purl помечается ``badpurl:`` и сравнивается как строка."""
    if purl:
        try:
            c = canonicalize(purl)
            return c.strict, c.loose
        except PurlError:
            key = "badpurl:" + purl
            return key, key
    g = f"{group}/" if group else ""
    key = f"nopurl:{g}{name or ''}@{version or ''}"
    return key, key
