"""Процесс-обвязка для cyclonedx-python-lib. Печатает «сырое наблюдение» одной строкой JSON.

Запускается адаптером ``cdx-python`` в отдельном процессе: ``python -m
sbomdiff.adapters._cdx_python_runner <bom.json>``.
"""

from __future__ import annotations

import json
import sys

# Исключения, которые библиотека бросает штатно при некорректном документе.
# Всё остальное (TypeError, AttributeError, KeyError и т. п.) считается падением.
_EXPECTED = ("JSONDecodeError", "ValueError", "InvalidUriException",
             "InvalidRelatedComponentException", "UnknownHashTypeException",
             "UnknownComponentDependencyException", "SerializationOfUnsupportedComponentTypeException",
             "MissingOptionalDependencyException", "InvalidBomRefException",
             "LicenseExpressionAlongWithOthersException", "InvalidNistQuantumSecurityLevelException",
             "InvalidCreIdException", "InvalidOmniBorIdException", "InvalidSwhidException",
             "InvalidLocaleTypeException", "NoPropertiesProvidedException")


def _walk(components, depth, out):
    for c in components or []:
        out.append({
            "bom_ref": c.bom_ref.value if c.bom_ref and c.bom_ref.value else "",
            "group": c.group or "",
            "name": c.name,
            "version": c.version or "",
            "purl": c.purl.to_string() if c.purl is not None else "",
            "hashes": [[h.alg.value if hasattr(h.alg, "value") else str(h.alg), h.content]
                       for h in (c.hashes or [])],
            "depth": depth,
        })
        _walk(c.components, depth + 1, out)


def main(path: str) -> dict:
    from cyclonedx.model.bom import Bom

    with open(path, "rb") as f:
        data = json.loads(f.read())
    if not isinstance(data, dict):
        raise ValueError("top-level JSON value is not an object")
    bom = Bom.from_json(data)  # type: ignore[attr-defined]
    comps: list[dict] = []
    _walk(bom.components, 0, comps)
    deps = []
    for d in bom.dependencies or []:
        for t in d.dependencies or []:
            deps.append([d.ref.value, t.ref.value])
    return {"status": "accepted", "components": comps, "dependencies": deps}


if __name__ == "__main__":
    sys.setrecursionlimit(5000)
    try:
        out = main(sys.argv[1])
    except RecursionError as exc:
        out = {"status": "crash", "error": f"RecursionError: {exc}"}
    except Exception as exc:  # noqa: BLE001 - классифицируем по типу ниже
        kind = type(exc).__name__
        status = "rejected" if kind in _EXPECTED or kind.endswith("Exception") and kind != "Exception" \
            else "crash"
        out = {"status": status, "error": f"{kind}: {exc}"[:600]}
    out.setdefault("components", [])
    out.setdefault("dependencies", [])
    sys.stdout.write(json.dumps(out) + "\n")
