"""Дифференциальный запуск: каждый документ корпуса подаётся всем потребителям."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import tempfile
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor

from . import __version__
from .oracle import compare, compare_metamorphic
from .transforms import TRANSFORMS


def sha256(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _metamorphic(path: str, observations, adapters) -> list:
    """Для каждого сканера и каждого преобразования T сравнить находки на D и T(D)."""
    out = []
    scanners = [(a, o) for a, o in zip(adapters, observations)
                if a.reports_findings and o.status == "accepted"]
    if not scanners:
        return out
    try:
        with open(path, "rb") as f:
            doc = json.loads(f.read())
    except (OSError, ValueError):
        return out
    if not isinstance(doc, dict):
        return out
    with tempfile.TemporaryDirectory(prefix="sbomdiff-meta-") as d:
        for tname, fn in TRANSFORMS.items():
            try:
                tdoc = fn(doc)
            except Exception:  # noqa: BLE001 - преобразование неприменимо к документу
                continue
            if tdoc == doc:
                continue
            tpath = os.path.join(d, f"{tname}.cdx.json")
            with open(tpath, "w", encoding="utf-8") as f:
                json.dump(tdoc, f)
            for a, base in scanners:
                tobs = a.observe(tpath)
                out.extend(compare_metamorphic(tname, base, tobs))
    return out


def run_one(path: str, adapters, metamorphic: bool = True) -> dict:
    with ThreadPoolExecutor(max_workers=len(adapters)) as ex:
        observations = list(ex.map(lambda a: a.observe(path), adapters))
    discrepancies = compare(observations)
    if metamorphic:
        discrepancies += _metamorphic(path, observations, adapters)
    return {
        "input": path,
        "sha256": sha256(path),
        "observations": [o.to_json() for o in observations],
        "discrepancies": [d.to_json() for d in discrepancies],
    }


def iter_inputs(paths: list[str]):
    for p in paths:
        if os.path.isdir(p):
            for root, _, files in os.walk(p):
                for f in sorted(files):
                    if f.endswith(".json"):
                        yield os.path.join(root, f)
        else:
            yield p


def run_corpus(paths: list[str], adapters, out_dir: str, log=print,
               metamorphic: bool = True) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    manifest = {
        "tool": f"sbom-diff-fuzz {__version__}",
        "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "python": platform.python_version(),
        "consumers": {a.name: a.version() for a in adapters},
    }
    buckets: "OrderedDict[str, dict]" = OrderedDict()
    n = 0
    with open(os.path.join(out_dir, "records.jsonl"), "w", encoding="utf-8") as rec:
        for path in sorted(set(iter_inputs(paths))):
            r = run_one(path, adapters, metamorphic)
            n += 1
            rec.write(json.dumps(r, ensure_ascii=False) + "\n")
            for d in r["discrepancies"]:
                b = buckets.setdefault(d["signature"], {"signature": d["signature"],
                                                        "class": d["class"], "count": 0,
                                                        "first": path, "examples": d["examples"]})
                b["count"] += 1
            log(f"{os.path.basename(path)}: "
                + (", ".join(sorted({d['class'] for d in r['discrepancies']})) or "совпадают"))
    manifest["inputs"] = n
    manifest["buckets"] = len(buckets)
    with open(os.path.join(out_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    with open(os.path.join(out_dir, "buckets.json"), "w", encoding="utf-8") as f:
        json.dump(list(buckets.values()), f, ensure_ascii=False, indent=2)
    return {"manifest": manifest, "buckets": list(buckets.values())}
