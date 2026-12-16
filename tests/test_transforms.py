from sbomdiff.transforms import canon_purl, flatten, sync_name, sync_version


def doc(*components):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": list(components)}


def test_canon_purl_rewrites_nested():
    d = doc({"name": "a", "purl": "pkg:NPM/A@1", "components": [{"name": "b", "purl": "pkg:PyPI/B_c@2"}]})
    t = canon_purl(d)
    assert t["components"][0]["purl"] == "pkg:npm/a@1"
    assert t["components"][0]["components"][0]["purl"] == "pkg:pypi/b-c@2"
    assert d["components"][0]["purl"] == "pkg:NPM/A@1"  # исходный документ не меняется


def test_sync_version_and_name():
    d = doc({"name": "left-pad", "version": "9", "purl": "pkg:npm/lodash@4.17.15"})
    assert sync_version(d)["components"][0]["version"] == "4.17.15"
    assert sync_name(d)["components"][0]["name"] == "lodash"


def test_sync_ignores_bad_purl():
    d = doc({"name": "x", "version": "1", "purl": "not-a-purl"})
    assert sync_name(d) == d and sync_version(d) == d


def test_flatten_keeps_all_components():
    d = doc({"name": "a", "bom-ref": "a", "components": [{"name": "b", "bom-ref": "b",
                                                          "components": [{"name": "c"}]}]})
    t = flatten(d)
    assert [c["name"] for c in t["components"]] == ["a", "b", "c"]
    assert all("components" not in c for c in t["components"])
