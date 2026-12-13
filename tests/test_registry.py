"""The registry's key list and the MPC's list of program codes: when they are fetched, what is refused, and what
happens when they cannot be fetched (SPEC.md, Key registry: Fetching and the cache). Nothing is fetched from the
network: download is replaced by a served dict."""

import json
from pathlib import Path

import pytest

from ades_sign import keylist, registry

GOLD = Path(__file__).parent / "gold"
LIST = json.loads((GOLD / "keys.json").read_text())  # updated 2027-01-01T00:00:00Z
RUBIN = next(
    fp
    for fp, e in keylist.load(GOLD / "keys.json", "2027-01-15T00:00:00Z").keys.items()
    if e["name"] == "rubin-test-2026a"
)
T0 = "2027-01-15T00:00:00Z"


def later(minutes):
    return f"2027-01-15T{minutes // 60:02d}:{minutes % 60:02d}:00Z"


@pytest.fixture
def served(monkeypatch, tmp_path):
    """What the registry serves: served[url] is (a list, as JSON, and its ETag), or an exception to raise. Fetches
    are counted in served["fetches"]."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    monkeypatch.delenv("ADES_SIGN_REGISTRY", raising=False)
    s = {"fetches": [], registry.registry_url(): (LIST, '"a"')}

    def download(url, etag=None):
        s["fetches"].append(url)
        got = s[url]
        if isinstance(got, Exception):
            raise got
        body, tag = got
        return None if etag == tag else (json.dumps(body).encode(), tag)

    monkeypatch.setattr(registry, "download", download)
    return s


def fetches(served):
    return len(served["fetches"])


def test_when_the_key_list_is_fetched(served):
    keys, warnings = registry.keys(T0)
    assert RUBIN in keys.keys and warnings == [] and fetches(served) == 1  # nothing cached: fetched
    registry.keys(later(30))
    assert fetches(served) == 1  # cached, half an hour old: not fetched
    registry.keys(later(30), want={"0" * 64})  # a key not in it: fetched
    registry.keys(later(33), want={"0" * 64})  # again, within 5 minutes: not fetched
    assert fetches(served) == 2
    registry.keys(later(36), want={"0" * 64})
    registry.keys(later(36 + 60))  # an hour after the last fetch (the 304 counts)
    assert fetches(served) == 4
    registry.keys(later(200), offline=True)  # --offline: never fetched
    assert fetches(served) == 4


def test_lists_refused(served):
    url = registry.registry_url()
    registry.keys(T0)
    for change, why in (({"updated": "2026-12-31T00:00:00Z"}, "older than the cached list's"),
                        ({"updated": "2027-01-15T01:06:00Z"}, "ahead of this clock"),
                        ({"format": 2}, "not a valid key list")):  # fmt: skip
        served[url] = (LIST | change, '"b"')
        with pytest.raises(ValueError, match=f"{why}.*kept the cached one.*delete"):
            registry.keys(later(60))
    served[url] = (LIST | {"updated": "2027-01-15T01:04:00Z"}, '"c"')  # within the skew: taken
    assert registry.keys(later(60))[0].updated == "2027-01-15T01:04:00Z"


def test_a_passed_retirement_cannot_be_dropped(served):
    """A list that retired a key on a date that has passed can't be followed by one that doesn't: a rolled-back
    registry, or a forged one, would bring the key back."""
    url = registry.registry_url()
    retired = json.loads(json.dumps(LIST))
    next(k for k in retired["keys"] if k["name"] == "rubin-test-2026a")["retired"] = "2027-01-14"
    served[url] = (retired, '"r"')
    registry.keys(T0)
    served[url] = (LIST | {"updated": "2027-01-15T00:00:00Z"}, '"s"')  # newer, but the retirement gone
    with pytest.raises(ValueError, match=f"a retirement in the cache is not in it, on its date: key {RUBIN}"):
        registry.keys(later(60))


def test_unavailable(served):
    url = registry.registry_url()
    served[url] = registry.Unavailable(f"{url}: HTTP 503")
    with pytest.raises(ValueError, match="none is cached"):
        registry.keys(T0)
    with pytest.raises(ValueError, match="no cached key list"):
        registry.keys(T0, offline=True)
    served[url] = (LIST, '"a"')
    registry.keys(T0)
    served[url] = registry.Unavailable(f"{url}: HTTP 503")
    keys, warnings = registry.keys(later(61))  # can't refresh: the cached list, with a warning
    assert RUBIN in keys.keys and "could not refresh the key list" in warnings[0]
    with pytest.raises(ValueError, match="30 days ago or more"):
        registry.keys("2027-02-14T00:00:00Z")
    assert "30 days ago or more" in registry.keys("2027-02-14T00:00:00Z", offline=True)[1][0]


def test_registry_url(monkeypatch):
    monkeypatch.setenv("ADES_SIGN_REGISTRY", "http://example.org/keys")
    with pytest.raises(ValueError, match="not an https URL"):
        registry.registry_url()
    monkeypatch.setenv("ADES_SIGN_REGISTRY", "https://example.org/keys/")
    assert registry.registry_url() == "https://example.org/keys/keys.v1.json"


def test_program_codes(served):
    programs = json.loads((GOLD / "programs.json").read_text())
    served[registry.PROGRAMS] = (programs, '"p"')
    found, warnings = registry.programs(T0, want={("W84", "M. Juric")})
    assert len(found) == len(programs) and warnings == [] and fetches(served) == 1
    registry.programs(later(10), want={("W84", "M. Juric")})  # listed: not fetched
    registry.programs(later(10), want={("W84", "Someone New")})  # not listed, tried within the hour: not fetched
    registry.programs(later(60), want={("W84", "Someone New")})  # an hour on: fetched (304)
    registry.programs(later(90), want={("W84", "Someone New")})  # again within the hour: not
    assert fetches(served) == 2
    served[registry.PROGRAMS] = registry.Unavailable("HTTP 503")
    found, warnings = registry.programs("2027-01-23T00:00:00Z")  # a week old, can't refresh: the cached list
    assert len(found) == len(programs) and "could not fetch the list of program codes" in warnings[0]
    served[registry.PROGRAMS] = ({"not": "a list"}, '"q"')
    assert "not a list of program codes" in registry.programs("2027-02-01T00:00:00Z")[1][0]


def test_cache_files_are_one_per_url(served):
    registry.keys(T0)
    assert [p.name[:5] for p in registry.cache_dir().iterdir()] == ["keys-"]  # no temporary file left
