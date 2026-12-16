from sbomdiff.model import ACCEPTED, CRASH, REJECTED, Component, Observation
from sbomdiff.oracle import compare, compare_metamorphic


def comp(purl, ref=None, depth=0):
    return Component.from_raw({"purl": purl, "bom_ref": ref, "depth": depth})


def lib(name, comps, deps=(), status=ACCEPTED, error=None):
    return Observation(name, status, error, list(comps), list(deps))


def scanner(name, comps, findings=()):
    return Observation(name, ACCEPTED, None, list(comps), [], set(findings),
                       reports_dependencies=False, reports_findings=True)


def classes(ds):
    return sorted(d.cls for d in ds)


def test_agreement():
    a = lib("a", [comp("pkg:npm/x@1")])
    b = lib("b", [comp("pkg:NPM/X@1")])
    assert compare([a, b]) == []


def test_accept_and_crash():
    a = lib("a", [])
    b = lib("b", [], status=REJECTED, error="ValueError: bad")
    c = lib("c", [], status=CRASH, error="panic: runtime error")
    assert classes(compare([a, b, c])) == ["ACCEPT", "CRASH"]


def test_dedup_purl_components():
    x = "pkg:maven/g/a@1?type=jar"
    assert classes(compare([lib("a", [comp(x), comp(x)]), lib("b", [comp(x)])])) == ["DEDUP"]
    assert classes(compare([lib("a", [comp(x)]), lib("b", [comp("pkg:maven/g/a@1")])])) == ["PURL"]
    assert classes(compare([lib("a", [comp(x)]), lib("b", [])])) == ["COMPONENTS"]


def test_deps():
    cs = [comp("pkg:npm/x@1", "x"), comp("pkg:npm/y@1", "y")]
    a = lib("a", cs, [("x", "y")])
    b = lib("b", cs, [])
    assert classes(compare([a, b])) == ["DEPS"]


def test_hide_and_phantom():
    a = lib("a", [comp("pkg:npm/x@1"), comp(None)])
    s = scanner("s", [comp("pkg:npm/z@1")])
    ds = compare([a, s])
    assert classes(ds) == ["HIDE", "PHANTOM"]


def test_metamorphic():
    base = scanner("s", [comp("pkg:npm/x@1")], {("pkg:npm/x@1", "GHSA-1")})
    same = scanner("s", [comp("pkg:npm/x@1")], {("pkg:npm/x@1", "GHSA-1")})
    more = scanner("s", [comp("pkg:npm/x@1")], {("pkg:npm/x@1", "GHSA-1"), ("pkg:npm/x@1", "GHSA-2")})
    assert compare_metamorphic("t", base, same) == []
    [d] = compare_metamorphic("t", base, more)
    assert d.cls == "META" and d.detail == "t:gain:npm"
