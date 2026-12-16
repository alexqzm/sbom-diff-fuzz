"""Интеграционные проверки адаптеров на зондах. Пропускаются, если потребитель не установлен."""

import os

import pytest

from sbomdiff.adapters import CdxGo, CdxPython, OsvScanner
from sbomdiff.model import ACCEPTED, REJECTED

PROBES = os.path.join(os.path.dirname(__file__), "..", "corpus", "seeds", "probes")


def probe(name):
    return os.path.join(PROBES, name + ".cdx.json")


@pytest.mark.parametrize("cls", [CdxPython, CdxGo, OsvScanner])
def test_baseline_components(cls):
    a = cls()
    if not a.available():
        pytest.skip(f"{a.name} не установлен")
    o = a.observe(probe("p01_baseline"))
    assert o.status == ACCEPTED
    assert {c.loose for c in o.components} >= {"pkg:pypi/requests@2.19.0", "pkg:npm/lodash@4.17.15"}


@pytest.mark.parametrize("cls", [CdxPython, CdxGo])
def test_nested_flattened(cls):
    a = cls()
    if not a.available():
        pytest.skip(f"{a.name} не установлен")
    o = a.observe(probe("p02_nested"))
    assert len(o.components) == 4
    assert max(c.depth for c in o.components) == 2


def test_python_rejects_bad_hash_alg():
    o = CdxPython().observe(probe("p13_hash_alg_case"))
    assert o.status == REJECTED and "HashAlgorithm" in (o.error or "")


def test_python_reports_invalid_json(tmp_path):
    p = tmp_path / "x.json"
    p.write_text("{")
    assert CdxPython().observe(str(p)).status == REJECTED
