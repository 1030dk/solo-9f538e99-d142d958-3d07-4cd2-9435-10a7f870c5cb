"""Request/response schemas for the precheck API (documented in /docs)."""
from __future__ import annotations

from typing import Any, Optional

from pydantic import AliasChoices, BaseModel, Field, field_validator, model_validator


class PolicySnapshot(BaseModel):
    """One routing snapshot: the parsed JSON output of the two `ip` commands."""

    rules: list[dict[str, Any]] = Field(
        ..., description="Parsed JSON array from `ip -j -4 rule show`"
    )
    routes: list[dict[str, Any]] = Field(
        ..., description="Parsed JSON array from `ip -j -4 route show table all`"
    )


_EXAMPLE_RULES = [
    {"priority": 0, "src": "all", "table": "local"},
    {"priority": 100, "src": "10.0.0.0/8", "table": "100"},
    {"priority": 32766, "src": "all", "table": "main"},
    {"priority": 32767, "src": "all", "table": "default"},
]

_EXAMPLE_ROUTES_BEFORE = [
    {"dst": "10.0.0.0/8", "dev": "eth0", "protocol": "kernel", "scope": "link",
     "src": "10.0.0.2", "table": "local"},
    {"dst": "default", "gateway": "192.0.2.1", "dev": "eth0",
     "protocol": "static", "table": "main"},
    {"dst": "10.0.0.0/8", "dev": "eth0", "protocol": "kernel", "scope": "link",
     "src": "10.0.0.2", "table": "main"},
    {"dst": "default", "gateway": "198.51.100.1", "dev": "eth1",
     "protocol": "static", "table": "100"},
]

_EXAMPLE_ROUTES_AFTER = [
    {"dst": "10.0.0.0/8", "dev": "eth0", "protocol": "kernel", "scope": "link",
     "src": "10.0.0.2", "table": "local"},
    {"dst": "default", "gateway": "192.0.2.1", "dev": "eth0",
     "protocol": "static", "table": "main"},
    {"dst": "10.0.0.0/8", "dev": "eth0", "protocol": "kernel", "scope": "link",
     "src": "10.0.0.2", "table": "main"},
    {"dst": "default", "gateway": "203.0.113.1", "dev": "eth2",
     "protocol": "static", "table": "100"},
    {"dst": "198.51.100.128/25", "type": "blackhole", "table": "100"},
]


class BatchRange(BaseModel):
    """One named source/destination CIDR pair inside a batch precheck."""

    name: str = Field(
        ...,
        validation_alias=AliasChoices("name", "label"),
        description="Label for the reporting group, e.g. `office`",
    )
    source_cidr: str = Field(
        ...,
        validation_alias=AliasChoices(
            "source_cidr", "src_cidr", "source", "src"
        ),
        description="Source IPv4 CIDR",
    )
    destination_cidr: str = Field(
        ...,
        validation_alias=AliasChoices(
            "destination_cidr", "dst_cidr", "destination", "dst"
        ),
        description="Destination IPv4 CIDR",
    )

    model_config = {"populate_by_name": True}

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, value: str) -> str:
        text = value.strip()
        if not text:
            raise ValueError("range name must not be empty")
        return text


class PrecheckRequest(BaseModel):
    """Single-range precheck: one source/destination CIDR.

    A batch payload (a ``ranges`` list instead of the two CIDRs) is also
    accepted here so existing callers can submit batches to the same URL; the
    response is then the batch envelope rather than the single report.
    """

    source_cidr: Optional[str] = Field(
        None, description="Source IPv4 CIDR, e.g. `10.0.0.0/8`; `0.0.0.0/0` is allowed"
    )
    destination_cidr: Optional[str] = Field(
        None, description="Destination IPv4 CIDR; `0.0.0.0/0` is allowed"
    )
    ranges: Optional[list["BatchRange"]] = Field(
        None,
        validation_alias=AliasChoices("ranges", "targets", "groups", "items"),
        description=(
            "Batch mode: 2 to 8 named source/destination CIDR ranges instead of "
            "a single source_cidr/destination_cidr pair"
        ),
    )
    before: PolicySnapshot
    after: PolicySnapshot

    model_config = {
        "populate_by_name": True,
        "json_schema_extra": {
            "examples": [
                {
                    "source_cidr": "10.0.0.0/8",
                    "destination_cidr": "198.51.100.0/24",
                    "before": {
                        "rules": _EXAMPLE_RULES,
                        "routes": _EXAMPLE_ROUTES_BEFORE,
                    },
                    "after": {
                        "rules": _EXAMPLE_RULES,
                        "routes": _EXAMPLE_ROUTES_AFTER,
                    },
                }
            ]
        },
    }

    @model_validator(mode="after")
    def _single_or_batch(self) -> "PrecheckRequest":
        has_single = self.source_cidr is not None and self.destination_cidr is not None
        half_single = (self.source_cidr is None) != (self.destination_cidr is None)
        if self.ranges is not None:
            if has_single or half_single:
                raise ValueError(
                    "submit either source_cidr/destination_cidr or ranges, not both"
                )
            if not 2 <= len(self.ranges) <= 8:
                raise ValueError("ranges must contain 2 to 8 entries")
            return self
        if half_single:
            raise ValueError(
                "source_cidr and destination_cidr must be submitted together"
            )
        if not has_single:  # pragma: no cover - covered by the batch model
            raise ValueError(
                "missing source_cidr/destination_cidr (or 2..8 ranges for a batch)"
            )
        return self


class BatchPrecheckRequest(BaseModel):
    """One snapshot pair shared by 2..8 named source/destination ranges."""

    before: PolicySnapshot
    after: PolicySnapshot
    ranges: list[BatchRange] = Field(
        ...,
        validation_alias=AliasChoices("ranges", "targets", "groups", "items"),
        min_length=2,
        max_length=8,
        description="2 to 8 named source/destination CIDR ranges, reported in order",
    )

    model_config = {
        "populate_by_name": True,
        "json_schema_extra": {
            "examples": [
                {
                    "before": {
                        "rules": _EXAMPLE_RULES,
                        "routes": _EXAMPLE_ROUTES_BEFORE,
                    },
                    "after": {
                        "rules": _EXAMPLE_RULES,
                        "routes": _EXAMPLE_ROUTES_AFTER,
                    },
                    "ranges": [
                        {"name": "office", "source_cidr": "10.0.0.0/8",
                         "destination_cidr": "198.51.100.0/24"},
                        {"name": "monitoring", "source_cidr": "10.20.0.0/16",
                         "destination_cidr": "198.51.100.0/25"},
                    ],
                }
            ]
        }
    }


class RouteResult(BaseModel):
    """One forwarding result: unicast (dev+nexthop), blackhole, or no_route."""

    type: str = Field(..., description="'unicast', 'blackhole' or 'no_route'")
    dev: Optional[str] = Field(None, description="Egress interface (unicast only)")
    gateway: Optional[str] = Field(None, description="Next hop, null for on-link (unicast only)")


class ExamplePair(BaseModel):
    source: str
    destination: str


class ChangeGroup(BaseModel):
    before: RouteResult
    after: RouteResult
    count: str = Field(..., description="Number of address pairs, decimal string")
    example: ExamplePair = Field(..., description="One address pair from this group")
    basis_before: dict[str, Any] = Field(
        ..., description="Rule/table/prefix that produced the 'before' result"
    )
    basis_after: dict[str, Any] = Field(
        ..., description="Rule/table/prefix that produced the 'after' result"
    )


class Summary(BaseModel):
    source_cidr: str
    destination_cidr: str
    total_pairs: str
    changed_pairs: str
    unchanged_pairs: str
    group_count: int


class PrecheckResponse(BaseModel):
    summary: Summary
    groups: list[ChangeGroup] = Field(
        ..., description="Only address pairs whose forwarding result changes"
    )


class BatchRangeResult(BaseModel):
    """One named range in submission order: either a report or its own error.

    A successful entry carries the same report ``POST /precheck`` returns for
    that range alone, under ``report``; ``summary`` and ``groups`` mirror it at
    the top level so callers can read a group entry directly.
    """

    name: str
    source_cidr: str = Field(..., description="CIDR as submitted")
    destination_cidr: str = Field(..., description="CIDR as submitted")
    report: Optional[PrecheckResponse] = Field(
        None, description="The group's report, identical to a standalone precheck"
    )
    summary: Optional[Summary] = Field(
        None, description="Mirror of report.summary for convenient access"
    )
    groups: Optional[list[ChangeGroup]] = Field(
        None, description="Mirror of report.groups for convenient access"
    )
    error: Optional[str] = Field(
        None, description="Set instead of report when this group cannot be computed"
    )
    error_code: Optional[str] = Field(
        None, description="Machine-readable error kind: 'invalid_cidr' or 'too_many_cells'"
    )

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "name": "office",
                    "source_cidr": "10.0.0.0/8",
                    "destination_cidr": "198.51.100.0/24",
                    "report": {
                        "summary": {
                            "source_cidr": "10.0.0.0/8",
                            "destination_cidr": "198.51.100.0/24",
                            "total_pairs": "4294967296",
                            "changed_pairs": "4294967296",
                            "unchanged_pairs": "0",
                            "group_count": 1,
                        },
                        "groups": [],
                    },
                    "summary": {
                        "source_cidr": "10.0.0.0/8",
                        "destination_cidr": "198.51.100.0/24",
                        "total_pairs": "4294967296",
                        "changed_pairs": "4294967296",
                        "unchanged_pairs": "0",
                        "group_count": 1,
                    },
                    "groups": [],
                    "error": None,
                },
                {
                    "name": "bad",
                    "source_cidr": "10.0.0.0/33",
                    "destination_cidr": "198.51.100.0/24",
                    "report": None,
                    "summary": None,
                    "groups": None,
                    "error": "source_cidr: invalid IPv4 prefix '10.0.0.0/33' (...)",
                    "error_code": "invalid_cidr",
                },
            ]
        }
    }


class BatchPrecheckResponse(BaseModel):
    results: list[BatchRangeResult] = Field(
        ..., description="One entry per submitted range, in submission order"
    )
    ranges: Optional[list[BatchRangeResult]] = Field(
        None, description="Mirror of results, in submission order"
    )
