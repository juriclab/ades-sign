"""A PSV file's observations, read strictly (SPEC.md, Observations): any doubt makes the file malformed."""

import re
from dataclasses import dataclass

from .core import Malformed
from .keylist import STATION


@dataclass(frozen=True)
class Observation:
    """A data record: its line number (from 1), station, prog field (None if it has none, or it is blank), and the
    name of its block's submitter (None if the block has none)."""

    line: int
    station: str
    prog: str | None
    submitter: str | None


def read(data):
    """The observations of a PSV file's bytes. Malformed if the file is (SPEC.md, Observations)."""
    if b"\r" in data:
        raise Malformed("the file has a carriage return")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise Malformed("the file is not UTF-8") from None
    observations, keyword, header = [], None, Header()
    for n, line in enumerate(text.split("\n")[:-1], 1):  # the file ends with a line feed (core.parse)
        if not line.strip(" \t"):
            raise Malformed(f"line {n}: an empty or blank line")
        if line[0] in "#!":
            keyword = header.context(line, keyword)
            continue
        fields = [f.strip(" ") for f in line.split("|")]
        if all(re.match("[a-z]", f) for f in fields):
            keyword = checked_keyword(n, fields)
        else:
            observations.append(observation(n, fields, keyword, header.submitter))
    return observations


class Header:
    """What the context records say: a block's submitter. A new block (# observatory) has none until it says."""

    def __init__(self):
        self.submitter, self.section = None, None

    def context(self, line, keyword):
        """Takes a context record; returns the keyword record in force after it (None once a new block starts)."""
        if line[0] == "#":
            self.section = line[1:].strip(" \t").split(" ")[0]
            if self.section == "observatory":
                self.submitter, keyword = None, None
        elif self.section == "submitter" and re.match(r"! name ", line):
            self.submitter = line[len("! name ") :].strip(" ")
        return keyword


def checked_keyword(n, fields):
    """A keyword record's fields: stn exactly once, and no field twice."""
    if len(set(fields)) != len(fields):
        raise Malformed(f"line {n}: a keyword record names a field twice")
    if "stn" not in fields:
        raise Malformed(f"line {n}: a keyword record without stn (radar, say), which this version does not cover")
    return fields


def observation(n, fields, keyword, submitter):
    """The Observation of a data record (fields: its fields) under a keyword record."""
    if keyword is None:
        raise Malformed(f"line {n}: a data record before any keyword record")
    if len(fields) != len(keyword):
        raise Malformed(f"line {n}: {len(fields)} fields, and its keyword record has {len(keyword)}")
    row = dict(zip(keyword, fields, strict=True))
    if not re.fullmatch(STATION, row["stn"]):
        raise Malformed(f"line {n}: stn {row['stn']!r} is not a station (3 or 4 letters and digits)")
    return Observation(n, row["stn"], row.get("prog") or None, submitter)
