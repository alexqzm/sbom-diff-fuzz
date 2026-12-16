"""Дифференциальный оракул: сравнение наблюдений разных потребителей на одном документе.

Классы расхождений этапа 1 (полный список в README, раздел 6):

* ``CRASH``   — падение, паника, непредусмотренное исключение или тайм-аут;
* ``ACCEPT``  — один потребитель принял документ, другой отклонил;
* ``DEDUP``   — библиотеки видят одинаковые компоненты, но в разном количестве;
* ``PURL``    — компоненты совпадают по ``тип/имя@версия``, но purl прочитан по-разному;
* ``COMPONENTS`` — библиотеки разбора извлекли разные наборы компонентов;
* ``DEPS``    — библиотеки извлекли разные графы зависимостей;
* ``HIDE``    — компонент с корректным purl виден библиотекам, но не сканеру;
* ``PHANTOM`` — сканер сообщает о компоненте, которого нет у библиотек;
* ``META``    — сканер выдаёт разные находки на документе D и на его
  эквивалентном преобразовании T(D) (см. transforms.py).

Каждое расхождение получает сигнатуру. Документы с одинаковой сигнатурой попадают
в одну «корзину поведения».
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .model import ACCEPTED, CRASH, REJECTED, TIMEOUT, Observation


@dataclass
class Discrepancy:
    cls: str
    consumers: tuple[str, ...]
    detail: str
    examples: list[str] = field(default_factory=list)

    @property
    def signature(self) -> str:
        return f"{self.cls}|{','.join(self.consumers)}|{self.detail}"

    def to_json(self) -> dict:
        return {"class": self.cls, "consumers": list(self.consumers), "detail": self.detail,
                "signature": self.signature, "examples": self.examples[:5]}


def _err_head(err: str | None) -> str:
    """Короткая форма ошибки для сигнатуры: тип исключения без чисел и кавычек."""
    if not err:
        return "?"
    head = err.strip().splitlines()[0]
    head = head.split(":", 1)[0] if ":" in head else head
    head = re.sub(r"\d+", "N", head)
    return head[:80]


def _tag(key: str, depth: int = 0) -> str:
    if key.startswith(("nopurl:", "badpurl:")):
        base = key.split(":", 1)[0]
    else:
        base = key[4:].split("/", 1)[0] if key.startswith("pkg:") else "?"
    return base + ("/nested" if depth > 0 else "")


def _depths(obs: Observation, attr: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for c in obs.components:
        k = getattr(c, attr)
        out[k] = min(out.get(k, c.depth), c.depth)
    return out


def compare(observations: list[Observation]) -> list[Discrepancy]:
    found: list[Discrepancy] = []
    by_name = {o.consumer: o for o in observations}

    # 1. Падения и тайм-ауты.
    for o in observations:
        if o.status in (CRASH, TIMEOUT):
            found.append(Discrepancy("CRASH", (o.consumer,),
                                     o.status if o.status == TIMEOUT else _err_head(o.error),
                                     [o.error or ""]))

    # 2. Расхождение вердиктов приёма.
    acc = sorted(o.consumer for o in observations if o.status == ACCEPTED)
    rej = sorted(o.consumer for o in observations if o.status == REJECTED)
    if acc and rej:
        details = ";".join(f"{n}:{_err_head(by_name[n].error)}" for n in rej)
        found.append(Discrepancy("ACCEPT", tuple(acc + rej),
                                 f"accept={','.join(acc)} reject={details}",
                                 [by_name[n].error or "" for n in rej]))

    accepted = [o for o in observations if o.status == ACCEPTED]
    libs = [o for o in accepted if o.reports_dependencies]
    scanners = [o for o in accepted if not o.reports_dependencies]

    # 3. Библиотеки между собой (попарно с первой как опорной).
    for i in range(len(libs)):
        for j in range(i + 1, len(libs)):
            found.extend(_compare_libs(libs[i], libs[j]))

    # 4. Сканеры против объединения библиотек (только компоненты с корректным purl).
    if libs:
        lib_loose: dict[str, int] = {}
        for o in libs:
            for k, d in _depths(o, "loose").items():
                if k.startswith("pkg:"):
                    lib_loose[k] = min(lib_loose.get(k, d), d)
        for s in scanners:
            s_loose = {k for k in s.loose_set() if k.startswith("pkg:")}
            missing = sorted(set(lib_loose) - s_loose)
            extra = sorted(s_loose - set(lib_loose))
            if missing:
                tags = sorted({_tag(k, lib_loose[k]) for k in missing})
                found.append(Discrepancy("HIDE", (s.consumer,), "missing=" + "+".join(tags),
                                         missing))
            if extra:
                tags = sorted({_tag(k) for k in extra})
                found.append(Discrepancy("PHANTOM", (s.consumer,), "extra=" + "+".join(tags),
                                         extra))
    return found


def _compare_libs(a: Observation, b: Observation) -> list[Discrepancy]:
    out: list[Discrepancy] = []
    pair = (a.consumer, b.consumer)
    sa, sb = a.strict_multiset(), b.strict_multiset()
    if sa != sb:
        if set(sa) == set(sb):
            diff = sorted(k for k in sa if sa[k] != sb[k])
            out.append(Discrepancy("DEDUP", pair,
                                   "+".join(sorted({_tag(k) for k in diff})),
                                   [f"{k}: {sa[k]} vs {sb[k]}" for k in diff]))
        elif a.loose_set() == b.loose_set():
            only = sorted(set(sa) ^ set(sb))
            out.append(Discrepancy("PURL", pair, "+".join(sorted({_tag(k) for k in only})),
                                   only))
        else:
            da, db = _depths(a, "loose"), _depths(b, "loose")
            only_a = sorted(set(da) - set(db))
            only_b = sorted(set(db) - set(da))
            detail = (f"only_{a.consumer}=" + "+".join(sorted({_tag(k, da[k]) for k in only_a}))
                      + f" only_{b.consumer}=" + "+".join(sorted({_tag(k, db[k]) for k in only_b})))
            out.append(Discrepancy("COMPONENTS", pair, detail,
                                   [f"only {a.consumer}: {k}" for k in only_a]
                                   + [f"only {b.consumer}: {k}" for k in only_b]))
    ea, eb = a.dependency_edges(), b.dependency_edges()
    if ea != eb:
        only = sorted(ea ^ eb)
        kind = "dangling" if any(x.startswith("ref:") or y.startswith("ref:") for x, y in only) \
            else "edges"
        out.append(Discrepancy("DEPS", pair, kind,
                               [f"{'only ' + a.consumer if e in ea else 'only ' + b.consumer}: "
                                f"{e[0]} -> {e[1]}" for e in only]))
    return out


def compare_metamorphic(tname: str, base: Observation, tobs: Observation) -> list[Discrepancy]:
    """Сравнить находки сканера на D (``base``) и T(D) (``tobs``)."""
    if tobs.status != ACCEPTED:
        return [Discrepancy("META", (base.consumer,), f"{tname}:status={tobs.status}",
                            [tobs.error or ""])]
    if base.findings == tobs.findings:
        return []
    lost = sorted(base.findings - tobs.findings)
    gained = sorted(tobs.findings - base.findings)
    keys = {k for k, _ in lost} | {k for k, _ in gained}
    tags = "+".join(sorted({_tag(k) for k in keys}))
    direction = ("gain" if gained and not lost else "loss" if lost and not gained else "mixed")
    ex = [f"T(D) gains {k} {v}" for k, v in gained] + [f"T(D) loses {k} {v}" for k, v in lost]
    return [Discrepancy("META", (base.consumer,), f"{tname}:{direction}:{tags}", ex)]
