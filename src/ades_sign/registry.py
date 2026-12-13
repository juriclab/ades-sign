"""The key registry's list and the MPC's list of program codes, fetched and cached (SPEC.md, Key registry: Fetching
and the cache; Signing)."""

import datetime
import hashlib
import json
import os
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

from . import keylist
from .version import __version__

REGISTRY = "https://juriclab.github.io/ades-keys-registry"  # ADES_SIGN_REGISTRY names another
PROGRAMS = "https://minorplanetcenter.net/static/downloadable-files/program_codes.json"  # or ADES_SIGN_PROGRAMS
HOUR, MINUTE, DAY = datetime.timedelta(hours=1), datetime.timedelta(minutes=1), datetime.timedelta(days=1)
REFRESH, UNKNOWN, STALE, SKEW = HOUR, 5 * MINUTE, 30 * DAY, 5 * MINUTE  # the key list
PROGRAMS_REFRESH, PROGRAMS_UNKNOWN = 7 * DAY, HOUR  # the list of program codes
PROGRAM_FIELDS = ("observatory_code", "contact_name", "program_code_base62")


class Unavailable(Exception):
    """A list could not be fetched."""


def download(url, etag=None):
    """(body, ETag) of a URL, or None if it has not changed since the ETag. Unavailable if it cannot be fetched."""
    headers = {"User-Agent": f"ades-sign/{__version__}"} | ({"If-None-Match": etag} if etag else {})
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as r:
            return r.read(), r.headers.get("ETag")
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return None
        raise Unavailable(f"{url}: HTTP {e.code}") from None
    except (urllib.error.URLError, OSError) as e:
        raise Unavailable(f"{url}: {getattr(e, 'reason', e)}") from None


def cache_dir():
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "ades-sign"


def state_path(kind, url):
    """The cache file of a list from a URL: one per URL."""
    return cache_dir() / f"{kind}-{hashlib.sha256(url.encode()).hexdigest()[:16]}.json"


def read_state(path):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return None


def write_state(path, state):
    """Writes a cache file atomically: a verifier running at the same time reads the old one or the new one."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    with os.fdopen(fd, "w") as f:
        json.dump(state, f)
    os.replace(tmp, path)


def at(time):
    return datetime.datetime.fromisoformat(time)


# The key list


def registry_url():
    """The URL of the registry's list in the format this package reads."""
    base = os.environ.get("ADES_SIGN_REGISTRY") or REGISTRY
    if not base.startswith("https://"):
        raise ValueError(f"ADES_SIGN_REGISTRY: {base}: not an https URL")
    return f"{base.rstrip('/')}/keys.v{keylist.FORMAT}.json"


def keys(now, offline=False, want=()):
    """(the registry's KeyList, warnings), from the cache, fetched first as the rules say (want: the fingerprints of
    the file's signatures). ValueError if there is no list to use, or the registry served one to refuse."""
    url = registry_url()
    path = state_path("keys", url)
    state = read_state(path)
    warnings = []
    if offline:
        if state is None:
            raise ValueError(f"--offline: no cached key list for {url}: run once without --offline")
        warnings += stale(state, now)
    elif needs_fetch(state, now, want):
        state, warnings = fetched(url, path, state, now)
    return keylist.loads(state["text"], now), warnings


def needs_fetch(state, now, want):
    """Whether to fetch the key list: none cached, its last fetch an hour ago or more, or a key not in it (if the
    last try was 5 minutes ago or more)."""
    if state is None or at(now) - at(state["fetched"]) >= REFRESH:
        return True
    listed = set(keylist.loads(state["text"], now).keys)
    return bool(set(want) - listed) and at(now) - at(state["tried"]) >= UNKNOWN


def fetched(url, path, state, now):
    """(the cache state after fetching the key list, warnings)."""
    tried = {**state, "tried": now} if state else None
    try:
        got = download(url, state and state.get("etag"))
    except Unavailable as e:
        if state is None:
            raise ValueError(f"cannot fetch the key list, and none is cached: {e}") from None
        write_state(path, tried)
        if at(now) - at(state["fetched"]) >= STALE:
            raise ValueError(f"cannot fetch the key list ({e}), and the cached one was fetched 30 days ago or more"
                             ) from None  # fmt: skip
        return tried, [f"could not refresh the key list ({e}): using the one fetched at {state['fetched']}"]
    if got is None:  # not changed
        new = {**state, "tried": now, "fetched": now}
    else:
        text = got[0].decode()
        refused = refusal(text, state, now)
        if refused:
            if tried:
                write_state(path, tried)
            raise ValueError(f"the registry served a list to refuse ({refused}): kept the cached one. If the "
                             f"registry is right, delete {path} to fetch it afresh")  # fmt: skip
        new = {"url": url, "text": text, "etag": got[1], "fetched": now, "tried": now,
               "retirements": (state or {}).get("retirements", {})}  # fmt: skip
    new["retirements"] = passed(new, now)
    write_state(path, new)
    return new, []


def refusal(text, state, now):
    """Why a fetched key list must be refused, or None."""
    try:
        new = keylist.loads(text, now)
    except ValueError as e:
        return f"not a valid key list: {e}"
    if new.updated is None:
        return "no updated time"
    if at(new.updated) > at(now) + SKEW:
        return f"updated {new.updated} is ahead of this clock ({now})"
    if state is None:
        return None
    old = keylist.loads(state["text"], now)
    if old.updated and new.updated < old.updated:
        return f"updated {new.updated} is older than the cached list's ({old.updated})"
    lost = [fp for fp, date in state.get("retirements", {}).items() if (new.get(fp) or {}).get("retired") != date]
    return f"a retirement in the cache is not in it, on its date: key {lost[0]}" if lost else None


def passed(state, now):
    """The cache's retirements whose date has passed: those it had, and those of its list."""
    out = dict(state.get("retirements", {}))
    for fp, e in keylist.loads(state["text"], now).keys.items():
        if e["retired"] is not None and e["retired"] <= now[:10]:
            out[fp] = e["retired"]
    return out


def stale(state, now):
    if at(now) - at(state["fetched"]) >= STALE:
        return [f"the cached key list was fetched at {state['fetched']}, 30 days ago or more"]
    return []


# The list of program codes


def programs_url():
    return os.environ.get("ADES_SIGN_PROGRAMS") or PROGRAMS


def programs(now, offline=False, want=()):
    """(the MPC's list of program codes, or None if there is none to use; warnings), from the cache, fetched first
    as the rules say (want: the (station, submitter) pairs to look up)."""
    url = programs_url()
    path = state_path("programs", url)
    state = read_state(path)
    if offline:
        return (state and state["list"]), ([] if state else ["--offline: no cached list of program codes"])
    if not programs_need_fetch(state, now, want):
        return state["list"], []
    try:
        got = download(url, state and state.get("etag"))
        state = {**state, "fetched": now, "tried": now} if got is None else checked_programs(url, got, now)
    except (Unavailable, ValueError) as e:
        if state is not None:
            write_state(path, {**state, "tried": now})
        return (state and state["list"]), [f"could not fetch the list of program codes: {e}"]
    write_state(path, state)
    return state["list"], []


def programs_need_fetch(state, now, want):
    if state is None or at(now) - at(state["fetched"]) >= PROGRAMS_REFRESH:
        return True
    listed = {(e["observatory_code"], e["contact_name"]) for e in state["list"]}
    return bool(set(want) - listed) and at(now) - at(state["tried"]) >= PROGRAMS_UNKNOWN


def checked_programs(url, got, now):
    """The cache state of a fetched list of program codes. ValueError if it is not one."""
    data = json.loads(got[0])
    if not (isinstance(data, list) and all(isinstance(e, dict) and all(isinstance(e.get(f), str)
                                                                       for f in PROGRAM_FIELDS) for e in data)):  # fmt: skip
        raise ValueError("not a list of program codes")
    entries = [{f: e[f] for f in PROGRAM_FIELDS} for e in data]
    return {"url": url, "list": entries, "etag": got[1], "fetched": now, "tried": now}
