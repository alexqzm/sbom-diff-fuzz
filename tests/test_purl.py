import pytest

from sbomdiff.purl import PurlError, canonicalize, component_keys


@pytest.mark.parametrize("raw, strict", [
    ("pkg:PyPI/Flask_Cors@3.0.8", "pkg:pypi/flask-cors@3.0.8"),
    ("pkg:pypi/flask.cors@3.0.8", "pkg:pypi/flask-cors@3.0.8"),
    ("pkg:NPM/LODASH@4.17.15", "pkg:npm/lodash@4.17.15"),
    ("pkg:npm/%40babel/traverse@7.22.0", "pkg:npm/%40babel/traverse@7.22.0"),
    ("pkg:npm/@babel/traverse@7.22.0", "pkg:npm/%40babel/traverse@7.22.0"),
    ("pkg:maven/g/a@1?type=jar&classifier=", "pkg:maven/g/a@1?type=jar"),
    ("pkg:maven/g/a@1?type=jar&classifier=sources", "pkg:maven/g/a@1?classifier=sources&type=jar"),
    ("pkg:golang/golang.org/x/text@v0.3.5#//unicode//", "pkg:golang/golang.org/x/text@v0.3.5#unicode"),
])
def test_canonical(raw, strict):
    assert canonicalize(raw).strict == strict


def test_loose_drops_qualifiers():
    c = canonicalize("pkg:maven/g/a@1?type=jar#sub")
    assert c.loose == "pkg:maven/g/a@1"


def test_golang_keeps_case():
    # Для golang спецификация не требует нижнего регистра.
    assert canonicalize("pkg:golang/github.com/Azure/go@v1").strict == "pkg:golang/github.com/Azure/go@v1"


@pytest.mark.parametrize("bad", ["not-a-purl", "pkg:pypi", "pkg:/x@1"])
def test_bad(bad):
    with pytest.raises(PurlError):
        canonicalize(bad)


def test_component_keys_fallbacks():
    assert component_keys(None, "x", "1") == ("nopurl:x@1", "nopurl:x@1")
    assert component_keys(None, "x", "1", "g") == ("nopurl:g/x@1", "nopurl:g/x@1")
    assert component_keys("bogus", "x", "1")[0] == "badpurl:bogus"
