"""Командная строка: ``sbom-diff-fuzz versions | run | show``."""

from __future__ import annotations

import argparse
import json
import sys

from . import adapters as adapters_mod
from .runner import run_corpus, run_one


def _adapters(args):
    names = args.consumers.split(",") if args.consumers else None
    return adapters_mod.make(names, timeout=args.timeout)


def cmd_versions(args) -> int:
    for name, cls in adapters_mod.ALL.items():
        a = cls()
        print(f"{name:12s} {a.version() if a.available() else 'НЕ НАЙДЕН'}")
    return 0


def cmd_run(args) -> int:
    ads = _adapters(args)
    if len(ads) < 2:
        print("нужно хотя бы два доступных потребителя", file=sys.stderr)
        return 2
    res = run_corpus(args.inputs, ads, args.out, metamorphic=not args.no_metamorphic)
    print(f"\nдокументов: {res['manifest']['inputs']}, корзин: {len(res['buckets'])}")
    for b in res["buckets"]:
        print(f"  [{b['count']:3d}] {b['signature']}")
    return 0


def cmd_show(args) -> int:
    ads = _adapters(args)
    print(json.dumps(run_one(args.input, ads), ensure_ascii=False, indent=2))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="sbom-diff-fuzz",
                                description="Дифференциальный фаззинг потребителей SBOM")
    p.add_argument("--consumers", help="список через запятую (по умолчанию все доступные)")
    p.add_argument("--timeout", type=float, default=60.0)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("versions", help="версии потребителей").set_defaults(fn=cmd_versions)
    r = sub.add_parser("run", help="дифференциальный запуск на корпусе")
    r.add_argument("inputs", nargs="+")
    r.add_argument("--out", default="runs/latest")
    r.add_argument("--no-metamorphic", action="store_true",
                   help="не проверять метаморфные отношения для сканеров")
    r.set_defaults(fn=cmd_run)
    s = sub.add_parser("show", help="наблюдения и расхождения для одного документа")
    s.add_argument("input")
    s.set_defaults(fn=cmd_show)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
