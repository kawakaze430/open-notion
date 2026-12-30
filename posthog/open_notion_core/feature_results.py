"""Typed calculation and persistence results shared by the feature adapters."""

from typing import Any, NamedTuple

Row = dict[str, Any]


class Result(NamedTuple):
    payload: Row
    checksum: str
    units: int
    cost: int


class MutationResult(NamedTuple):
    status: int
    body: Row
    units: int
    cost: int
