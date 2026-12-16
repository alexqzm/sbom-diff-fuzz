#!/usr/bin/env python3
"""Генерирует ручные затравки-«зонды» в corpus/seeds/probes/.

Каждый зонд проверяет одну особенность чтения CycloneDX: регистр и кодирование
purl, вложенность, дубликаты, связи, версии спецификации и т. д. Комментарий к
зонду хранится в поле ``metadata.properties`` (имя ``sbomdiff:probe``), чтобы
документ оставался корректным.

Запуск: python3 scripts/make_seeds.py
"""

import json
import os
import uuid

OUT = os.path.join(os.path.dirname(__file__), "..", "corpus", "seeds", "probes")


def lib(name, version, purl, ref=None, **extra):
    c = {"type": "library", "name": name, "version": version, "bom-ref": ref or purl}
    if purl is not None:
        c["purl"] = purl
    c.update(extra)
    return c


def bom(probe, components, deps=None, spec="1.6", **extra):
    d = {
        "bomFormat": "CycloneDX",
        "specVersion": spec,
        "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, "sbomdiff:" + probe)),
        "version": 1,
        "metadata": {"properties": [{"name": "sbomdiff:probe", "value": probe}]},
        "components": components,
    }
    if deps is not None:
        d["dependencies"] = deps
    d.update(extra)
    return d


REQ = lib("requests", "2.19.0", "pkg:pypi/requests@2.19.0")
LODASH = lib("lodash", "4.17.15", "pkg:npm/lodash@4.17.15")
LOG4J = lib("log4j-core", "2.14.1", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            group="org.apache.logging.log4j")
XTEXT = lib("golang.org/x/text", "v0.3.5", "pkg:golang/golang.org/x/text@v0.3.5")
SMALLVEC = lib("smallvec", "1.6.0", "pkg:cargo/smallvec@1.6.0")

PROBES = {
    "p01_baseline": ("Пять экосистем, по одному уязвимому пакету, плоский список и связи",
                     bom("p01_baseline", [REQ, LODASH, LOG4J, XTEXT, SMALLVEC],
                         [{"ref": REQ["bom-ref"], "dependsOn": [LODASH["bom-ref"]]},
                          {"ref": LOG4J["bom-ref"], "dependsOn": []}])),
    "p02_nested": ("Уязвимые компоненты вложены в components другого компонента",
                   bom("p02_nested", [dict(lib("app", "1.0.0", "pkg:generic/app@1.0.0"),
                                           components=[REQ, dict(LODASH, components=[LOG4J])])])),
    "p03_duplicate_purl": ("Один purl у двух компонентов с разными bom-ref",
                           bom("p03_duplicate_purl",
                               [lib("requests", "2.19.0", "pkg:pypi/requests@2.19.0", "r1"),
                                lib("requests", "2.19.0", "pkg:pypi/requests@2.19.0", "r2")])),
    "p04_purl_case": ("purl с заглавными буквами в типе и имени",
                      bom("p04_purl_case",
                          [lib("Requests", "2.19.0", "pkg:PyPI/Requests@2.19.0", "a"),
                           lib("LODASH", "4.17.15", "pkg:NPM/LODASH@4.17.15", "b")])),
    "p05_purl_scoped_npm": ("npm с областью видимости: %40 и @ в пространстве имён",
                            bom("p05_purl_scoped_npm",
                                [lib("traverse", "7.22.0", "pkg:npm/%40babel/traverse@7.22.0", "a"),
                                 lib("traverse", "7.22.0", "pkg:npm/@babel/traverse@7.22.0", "b")])),
    "p06_purl_qualifiers": ("Квалификаторы в разном порядке и пустой квалификатор",
                            bom("p06_purl_qualifiers",
                                [lib("log4j-core", "2.14.1",
                                     "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar&classifier=",
                                     "a")])),
    "p07_no_purl": ("Компоненты без purl, только имя и версия",
                    bom("p07_no_purl", [lib("requests", "2.19.0", None, "a"),
                                        lib("lodash", "4.17.15", None, "b")])),
    "p08_bad_purl": ("Неразбираемые purl",
                     bom("p08_bad_purl", [lib("x", "1", "pkg:pypi", "a"),
                                          lib("y", "1", "not-a-purl", "b"),
                                          lib("z", "1", "pkg:/requests@2.19.0", "c")])),
    "p09_dangling_dep": ("Связь ссылается на несуществующий bom-ref",
                         bom("p09_dangling_dep", [REQ],
                             [{"ref": REQ["bom-ref"], "dependsOn": ["missing-ref"]}])),
    "p10_spec_1_7": ("specVersion 1.7", bom("p10_spec_1_7", [REQ, LODASH], spec="1.7")),
    "p11_spec_1_2": ("specVersion 1.2", bom("p11_spec_1_2", [REQ, LODASH], spec="1.2")),
    "p12_metadata_component": ("Уязвимый пакет только в metadata.component",
                               bom("p12_metadata_component", [LODASH])),
    "p13_hash_alg_case": ("Алгоритм хэша в нижнем регистре (не из перечисления схемы)",
                          bom("p13_hash_alg_case",
                              [dict(REQ, hashes=[{"alg": "sha-256", "content": "0" * 64}])])),
    "p14_unknown_field": ("Неизвестное поле на верхнем уровне и в компоненте",
                          bom("p14_unknown_field", [dict(REQ, x_extra=1)], x_unknown={"a": 1})),
    "p15_version_mismatch": ("version компонента расходится с версией в purl",
                             bom("p15_version_mismatch",
                                 [lib("requests", "2.31.0", "pkg:pypi/requests@2.19.0", "a")])),
    "p16_empty": ("Пустой список компонентов", bom("p16_empty", [])),
    "p17_purl_subpath": ("purl с подпутём и лишними косыми чертами",
                         bom("p17_purl_subpath",
                             [lib("text", "v0.3.5", "pkg:golang/golang.org/x/text@v0.3.5#//unicode//", "a")])),
    "p18_pypi_name_norm": ("Имя PyPI с _ и . вместо -",
                           bom("p18_pypi_name_norm",
                               [lib("Flask_Cors", "3.0.8", "pkg:pypi/Flask_Cors@3.0.8", "a"),
                                lib("flask.cors", "3.0.8", "pkg:pypi/flask.cors@3.0.8", "b")])),
    "p19_no_bomref": ("Компоненты без bom-ref",
                      bom("p19_no_bomref", [{k: v for k, v in REQ.items() if k != "bom-ref"}])),
    "p20_deep_nesting": ("Вложенность компонентов глубиной 300", None),
    "p21_duplicate_bomref": ("Два разных компонента с одинаковым bom-ref",
                             bom("p21_duplicate_bomref",
                                 [lib("requests", "2.19.0", "pkg:pypi/requests@2.19.0", "same"),
                                  lib("lodash", "4.17.15", "pkg:npm/lodash@4.17.15", "same")])),
    "p22_type_application": ("Уязвимый пакет с type=application, а не library",
                             bom("p22_type_application", [dict(REQ, type="application")])),
    "p23_purl_version_encoded": ("Версия в purl с %-кодированием",
                                 bom("p23_purl_version_encoded",
                                     [lib("text", "v0.3.5", "pkg:golang/golang.org/x/text@v0%2E3%2E5", "a")])),
    "p24_maven_no_namespace": ("Maven purl без groupId", bom("p24_maven_no_namespace",
                               [lib("log4j-core", "2.14.1", "pkg:maven/log4j-core@2.14.1", "a")])),
    "p25_name_mismatch": ("Поле name расходится с именем в purl",
                          bom("p25_name_mismatch",
                              [lib("left-pad", "4.17.15", "pkg:npm/lodash@4.17.15", "a")])),
    "p26_name_case": ("purl в нижнем регистре, поле name в верхнем",
                      bom("p26_name_case", [lib("LODASH", "4.17.15", "pkg:npm/lodash@4.17.15", "a")])),
    "p27_no_name_version": ("Поля name и version пустые, есть только purl",
                            bom("p27_no_name_version",
                                [{"type": "library", "name": "", "bom-ref": "a",
                                  "purl": "pkg:npm/lodash@4.17.15"}])),
}


def deep(n):
    leaf = dict(REQ)
    cur = leaf
    for i in range(n):
        cur = dict(lib(f"wrap{i}", "1.0.0", f"pkg:generic/wrap{i}@1.0.0"), components=[cur])
    return bom("p20_deep_nesting", [cur])


def main():
    os.makedirs(OUT, exist_ok=True)
    for name, (desc, doc) in PROBES.items():
        if name == "p20_deep_nesting":
            doc = deep(300)
        if name == "p12_metadata_component":
            doc["metadata"]["component"] = lib("lodash", "4.17.15", "pkg:npm/lodash@4.17.15", "root")
            doc["components"] = []
        doc["metadata"]["properties"].append({"name": "sbomdiff:description", "value": desc})
        with open(os.path.join(OUT, name + ".cdx.json"), "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=False, indent=1)
    print(f"{len(PROBES)} зондов в {os.path.normpath(OUT)}")


if __name__ == "__main__":
    main()
