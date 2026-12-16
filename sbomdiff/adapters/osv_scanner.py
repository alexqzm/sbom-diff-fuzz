"""Адаптер OSV-Scanner (Google) в режиме сканирования SBOM-файла.

Особенности, которые учитывает адаптер:

* OSV-Scanner распознаёт SBOM по имени файла, поэтому документ копируется во
  временный каталог как ``bom.cdx.json``;
* сканирование идёт только по локальной базе (``--offline-vulnerabilities``).
  Базу заранее скачивает ``scripts/fetch_osv_db.sh``. Если базы для экосистемы нет,
  OSV-Scanner молча сообщает 0 уязвимостей; адаптер ловит это по stderr и
  записывает предупреждение ``db-missing``;
* коды возврата: 0 — уязвимостей нет, 1 — есть, 128 — пакетов не найдено,
  127 — ошибка разбора файла.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile

from ..model import ACCEPTED, CRASH, REJECTED, TIMEOUT, Component, Observation
from .base import Adapter, run_proc, which

_DB_MISSING = re.compile(r"could not load db for (\S+) ecosystem")


class OsvScanner(Adapter):
    name = "osv-scanner"
    reports_dependencies = False
    reports_findings = True

    def _bin(self) -> str | None:
        return which(os.environ.get("SBOMDIFF_OSV_SCANNER", ""),
                     os.path.expanduser("~/go/bin/osv-scanner"), "osv-scanner")

    def available(self) -> bool:
        return self._bin() is not None

    def version(self) -> str:
        pr = run_proc([self._bin(), "--version"], 10)
        first = pr.stdout.strip().splitlines()[0] if pr.stdout.strip() else "?"
        return first

    def observe(self, path: str) -> Observation:
        obs = Observation(consumer=self.name, status=CRASH,
                          reports_dependencies=False, reports_findings=True)
        with tempfile.TemporaryDirectory(prefix="sbomdiff-osv-") as d:
            target = os.path.join(d, "bom.cdx.json")
            shutil.copyfile(path, target)
            pr = run_proc([self._bin(), "scan", "source", "-L", target,
                           "--offline-vulnerabilities", "--all-packages", "-f", "json"],
                          self.timeout, cwd=d)
        obs.elapsed = pr.elapsed
        if pr.timed_out:
            obs.status = TIMEOUT
            return obs
        for eco in sorted(set(_DB_MISSING.findall(pr.stderr))):
            obs.notes.append(f"db-missing:{eco}")
        if pr.returncode == 128:  # пакетов не найдено: документ прочитан, он пуст
            obs.status = ACCEPTED
            return obs
        if pr.returncode == 127 or "extraction failed" in pr.stderr:
            obs.status = REJECTED
            obs.error = _last_error(pr.stderr)
            return obs
        if pr.returncode not in (0, 1):
            obs.error = _last_error(pr.stderr) or f"exit {pr.returncode}"
            if "panic:" in pr.stderr:
                obs.error = "panic: " + pr.stderr.split("panic:", 1)[1][:400]
            return obs
        try:
            data = json.loads(pr.stdout)
        except json.JSONDecodeError:
            obs.error = "unparseable JSON output"
            return obs
        obs.status = ACCEPTED
        for res in data.get("results") or []:
            for pkg in res.get("packages") or []:
                p = pkg.get("package") or {}
                comp = Component.from_raw({"purl": p.get("purl"), "name": p.get("name"),
                                           "version": p.get("version")})
                obs.components.append(comp)
                for v in pkg.get("vulnerabilities") or []:
                    obs.findings.add((comp.loose, v.get("id", "?")))
        return obs


def _last_error(stderr: str) -> str:
    lines = [ln for ln in stderr.strip().splitlines() if "rror" in ln or "failed" in ln]
    return (lines[-1] if lines else stderr.strip()[-300:])[:600]
