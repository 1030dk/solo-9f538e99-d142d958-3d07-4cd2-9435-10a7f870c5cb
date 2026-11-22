"""Symbolic Linux IPv4 policy-routing engine for the dual-egress precheck API.

The module is pure stdlib so it can be unit-tested without FastAPI.

Model (everything outside this model is rejected with :class:`UnsupportedInput`):

* rules: lookup rules only, matched on ``src`` / ``dst`` selectors, consulted
  by ascending *distinct* priority.  The ``local`` table and rules pointing to
  it are skipped.
* routes: per table the prefixes are unique; longest-prefix match on the
  destination; supported types are single-path ``unicast`` (``dev`` plus
  optional ``gateway``), ``throw`` and ``blackhole``.
* lookup semantics: no matching route or a ``throw`` continues with the next
  rule; ``blackhole`` drops immediately; exhausting all rules yields
  ``no_route``.

The address space is never enumerated: source/destination CIDRs are split
symbolically into rectangles on which both snapshots have a constant result,
so the cost depends on the policy size, not on the number of addresses.
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from typing import Any, Optional, Union


class UnsupportedInput(ValueError):
    """The supplied snapshot or CIDR uses features outside the supported model."""


# ---------------------------------------------------------------------------
# prefixes and tables
# ---------------------------------------------------------------------------

def parse_prefix(value: Any, what: str) -> ipaddress.IPv4Network:
    """Parse an IPv4 CIDR ('all'/'default' mean 0.0.0.0/0, bare IPs mean /32)."""
    if not isinstance(value, str):
        raise UnsupportedInput(f"{what}: prefix must be a string, got {value!r}")
    text = value.strip()
    if text.lower() in ("all", "default"):
        return ipaddress.IPv4Network("0.0.0.0/0")
    if "/" not in text:
        text += "/32"
    try:
        return ipaddress.IPv4Network(text, strict=False)
    except ValueError as exc:
        raise UnsupportedInput(f"{what}: invalid IPv4 prefix {value!r} ({exc})") from exc


TABLE_NAME_TO_ID = {"unspec": 0, "local": 255, "main": 253, "default": 254}
LOCAL_TABLE_ID = 255
TableKey = Union[int, str]


def normalize_table(value: Any, what: str) -> TableKey:
    """Normalize a table reference so rules and routes compare consistently.

    Well-known names map to their ids; numeric strings map to ints; unknown
    (custom rt_tables) names are kept as strings and matched by name.
    """
    if isinstance(value, bool):
        raise UnsupportedInput(f"{what}: invalid table {value!r}")
    if isinstance(value, int):
        if 0 <= value <= 0xFFFFFFFF:
            return value
        raise UnsupportedInput(f"{what}: table id out of range: {value!r}")
    if isinstance(value, str):
        text = value.strip()
        if text in TABLE_NAME_TO_ID:
            return TABLE_NAME_TO_ID[text]
        if text.isdigit():
            num = int(text)
            if 0 <= num <= 0xFFFFFFFF:
                return num
            raise UnsupportedInput(f"{what}: table id out of range: {value!r}")
        if not text:
            raise UnsupportedInput(f"{what}: empty table name")
        return text
    raise UnsupportedInput(f"{what}: invalid table {value!r}")


# ---------------------------------------------------------------------------
# rules
# ---------------------------------------------------------------------------

RULE_ALLOWED_KEYS = {"priority", "src", "dst", "table", "action"}


@dataclass(frozen=True)
class Rule:
    priority: int
    src: ipaddress.IPv4Network
    dst: ipaddress.IPv4Network
    table: TableKey
    table_display: str


def parse_rules(raw: Any, label: str) -> list[Rule]:
    """Validate and normalize the JSON array from ``ip -j -4 rule show``."""
    if not isinstance(raw, list):
        raise UnsupportedInput(
            f"{label}: 'rules' must be the JSON array from `ip -j -4 rule show`"
        )
    rules: list[Rule] = []
    for idx, entry in enumerate(raw):
        what = f"{label} rule #{idx}"
        if not isinstance(entry, dict):
            raise UnsupportedInput(f"{what}: each rule must be a JSON object")
        extra = sorted(k for k in entry if k not in RULE_ALLOWED_KEYS)
        if extra:
            raise UnsupportedInput(
                f"{what}: unsupported attribute(s) {', '.join(extra)}; only "
                "'priority', 'src'/'dst' selectors and 'table' lookups are supported"
            )
        action = entry.get("action", "lookup")
        if action != "lookup":
            raise UnsupportedInput(
                f"{what}: unsupported rule action {action!r} "
                "(only table-lookup rules are supported)"
            )
        if "priority" not in entry:
            raise UnsupportedInput(f"{what}: missing 'priority'")
        priority = entry["priority"]
        if isinstance(priority, bool) or not isinstance(priority, int):
            if isinstance(priority, str) and priority.isdigit():
                priority = int(priority)
            else:
                raise UnsupportedInput(f"{what}: invalid priority {priority!r}")
        if "table" not in entry:
            raise UnsupportedInput(
                f"{what}: missing 'table' (only table-lookup rules are supported)"
            )
        table = normalize_table(entry["table"], what)
        if table == LOCAL_TABLE_ID:
            continue  # rules pointing to the local table are skipped
        src = parse_prefix(entry.get("src", "all"), f"{what} 'src'")
        dst = parse_prefix(entry.get("dst", "all"), f"{what} 'dst'")
        rules.append(Rule(priority, src, dst, table, str(entry["table"])))
    seen: set[int] = set()
    for rule in rules:
        if rule.priority in seen:
            raise UnsupportedInput(
                f"{label}: duplicate rule priority {rule.priority} "
                "(priorities must be distinct)"
            )
        seen.add(rule.priority)
    rules.sort(key=lambda r: r.priority)
    return rules


# ---------------------------------------------------------------------------
# routes
# ---------------------------------------------------------------------------

ROUTE_UNSUPPORTED_KEYS = {
    "nexthops",            # multipath routes
    "nhid",                # nexthop objects
    "via",                 # unexpected gateway encoding
    "encap", "encaptype", "mpls", "lwtstate",  # encapsulations
    "tos", "realms",       # extra selectors
}
ROUTE_SUPPORTED_TYPES = {"unicast", "throw", "blackhole"}


@dataclass(frozen=True)
class Route:
    prefix: ipaddress.IPv4Network
    rtype: str  # "unicast" | "throw" | "blackhole"
    dev: Optional[str]
    gateway: Optional[str]


def parse_routes(raw: Any, label: str) -> dict[TableKey, list[Route]]:
    """Validate and normalize the JSON array from ``ip -j -4 route show table all``."""
    if not isinstance(raw, list):
        raise UnsupportedInput(
            f"{label}: 'routes' must be the JSON array from "
            "`ip -j -4 route show table all`"
        )
    tables: dict[TableKey, list[Route]] = {}
    seen: set[tuple[TableKey, ipaddress.IPv4Network]] = set()
    for idx, entry in enumerate(raw):
        what = f"{label} route #{idx}"
        if not isinstance(entry, dict):
            raise UnsupportedInput(f"{what}: each route must be a JSON object")
        table = normalize_table(entry.get("table", "main"), what)
        if table == LOCAL_TABLE_ID:
            continue  # the local table is skipped entirely
        bad = sorted(k for k in entry if k in ROUTE_UNSUPPORTED_KEYS)
        if bad:
            raise UnsupportedInput(
                f"{what}: unsupported attribute(s) {', '.join(bad)}; multipath, "
                "nexthop objects, encapsulations and extra selectors are not supported"
            )
        rtype = entry.get("type", "unicast")
        if rtype not in ROUTE_SUPPORTED_TYPES:
            raise UnsupportedInput(
                f"{what}: unsupported route type {rtype!r} "
                "(only unicast, throw and blackhole are supported)"
            )
        if "dst" not in entry:
            raise UnsupportedInput(f"{what}: missing 'dst'")
        prefix = parse_prefix(entry["dst"], what)
        key = (table, prefix)
        if key in seen:
            raise UnsupportedInput(
                f"{label}: duplicate prefix {prefix} in table "
                f"{entry.get('table', 'main')!r} (prefixes must be unique per table)"
            )
        seen.add(key)
        dev = entry.get("dev")
        gateway = entry.get("gateway")
        if rtype == "unicast":
            if not isinstance(dev, str) or not dev.strip():
                raise UnsupportedInput(f"{what}: unicast route requires a non-empty 'dev'")
            if gateway is not None:
                if not isinstance(gateway, str):
                    raise UnsupportedInput(f"{what}: 'gateway' must be a string")
                try:
                    ipaddress.IPv4Address(gateway)
                except ValueError:
                    raise UnsupportedInput(f"{what}: invalid IPv4 gateway {gateway!r}")
        else:
            dev = None
            gateway = None
        tables.setdefault(table, []).append(Route(prefix, rtype, dev, gateway))
    return tables


# ---------------------------------------------------------------------------
# forwarding results
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Unicast:
    dev: str
    gateway: Optional[str]


@dataclass(frozen=True)
class Blackhole:
    pass


@dataclass(frozen=True)
class NoRoute:
    pass


BLACKHOLE = Blackhole()
NO_ROUTE = NoRoute()

Result = Union[Unicast, Blackhole, NoRoute]


def result_json(result: Result) -> dict:
    if isinstance(result, Unicast):
        return {"type": "unicast", "dev": result.dev, "gateway": result.gateway}
    if isinstance(result, Blackhole):
        return {"type": "blackhole"}
    return {"type": "no_route"}


# ---------------------------------------------------------------------------
# symbolic decision over address rectangles
# ---------------------------------------------------------------------------

@dataclass
class _Const:
    result: Result
    basis: dict


@dataclass
class _Split:
    dim: str  # "src" | "dst"


def _basis(rule: Rule, route: Route) -> dict:
    basis: dict[str, Any] = {
        "rule_priority": rule.priority,
        "table": rule.table_display,
        "route_prefix": str(route.prefix),
        "route_type": route.rtype,
    }
    if route.rtype == "unicast":
        basis["dev"] = route.dev
        basis["gateway"] = route.gateway
    return basis


def _no_route_basis() -> dict:
    return {
        "route_type": "no_route",
        "detail": "no usable route in any table selected by the rules",
    }


def _decide_rect(
    src: ipaddress.IPv4Network,
    dst: ipaddress.IPv4Network,
    rules: list[Rule],
    tables: dict[TableKey, list[Route]],
) -> Union[_Const, _Split]:
    """Decide the fate of the whole rectangle ``src`` x ``dst``.

    Returns ``_Const`` when every (source, destination) pair in the rectangle
    shares one forwarding result, or ``_Split`` when the rectangle must be
    subdivided along one dimension first.  Prefixes only ever relate as
    disjoint / superset / subset, so a rule or route either covers the whole
    rectangle, misses it, or lies strictly inside it (which forces a split).
    """
    for idx, rule in enumerate(rules):
        if not src.overlaps(rule.src) or not dst.overlaps(rule.dst):
            continue
        if not src.subnet_of(rule.src):
            return _Split("src")  # rule.src lies strictly inside src
        if not dst.subnet_of(rule.dst):
            return _Split("dst")  # rule.dst lies strictly inside dst
        # The rule covers the whole rectangle: consult its table.
        best: Optional[Route] = None
        has_inner = False
        for route in tables.get(rule.table, ()):
            if dst.subnet_of(route.prefix):
                # route.prefix covers the whole rectangle: longest prefix wins
                if best is None or route.prefix.prefixlen > best.prefix.prefixlen:
                    best = route
            elif route.prefix.subnet_of(dst):
                has_inner = True  # more-specific route strictly inside dst
        if has_inner:
            return _Split("dst")
        if best is None or best.rtype == "throw":
            continue  # no route or throw: keep consulting the next rules
        if best.rtype == "blackhole":
            return _Const(BLACKHOLE, _basis(rule, best))
        return _Const(Unicast(best.dev, best.gateway), _basis(rule, best))
    return _Const(NO_ROUTE, _no_route_basis())


MAX_CELLS = 100_000  # safety bound against pathologically fragmented inputs


Cell = tuple[ipaddress.IPv4Network, ipaddress.IPv4Network, _Const, _Const]
RectKey = tuple[int, int, int, int]


class DecisionCache:
    """Per-snapshot memo of rectangle decisions, shared by a whole batch.

    A rectangle is the pair (source subnet, destination subnet).  The routing
    decision depends only on that pair and on the snapshot, so storing it lets
    overlapping ranges (for example office and monitoring networks) reuse the
    result: each snapshot takes at most one routing decision for an identical
    pair anywhere in the batch.  The memoized values are immutable, so reusing
    them cannot affect counts, split geometry or the reported basis.

    Keys are plain integers (network address + prefix length for each side) so
    the memo stays compact.  ``MAX_CACHED_DECISIONS`` bounds memory; it exceeds
    the worst case of an accepted batch (8 ranges, each with at most MAX_CELLS
    leaves plus their split ancestors), so entries are not evicted in practice
    and each side really does take at most one decision per identical rectangle.
    """

    __slots__ = ("before", "after")

    MAX_CACHED_DECISIONS = 1_000_000

    def __init__(self) -> None:
        self.before: dict[RectKey, Union[_Const, _Split]] = {}
        self.after: dict[RectKey, Union[_Const, _Split]] = {}

    def decide(
        self,
        side: str,
        src: ipaddress.IPv4Network,
        dst: ipaddress.IPv4Network,
        snapshot: "Snapshot",
    ) -> Union[_Const, _Split]:
        memo = self.before if side == "before" else self.after
        key = (int(src.network_address), src.prefixlen,
               int(dst.network_address), dst.prefixlen)
        try:
            return memo[key]
        except KeyError:
            value = _decide_rect(src, dst, *snapshot)
            if len(memo) < self.MAX_CACHED_DECISIONS:
                memo[key] = value
            return value


def _enumerate_cells(
    src_net: ipaddress.IPv4Network,
    dst_net: ipaddress.IPv4Network,
    before: "Snapshot",
    after: "Snapshot",
    max_cells: Optional[int] = None,
    cache: Optional[DecisionCache] = None,
) -> list[Cell]:
    """Partition src_net x dst_net into rectangles where both snapshots are constant.

    Raises :class:`UnsupportedInput` as soon as more than ``max_cells`` cells
    are produced, so a batch can catch the failure for one wide range and keep
    the complete reports of the narrower ranges.  When ``cache`` is supplied,
    per-snapshot decisions for identical (source subnet, destination subnet)
    pairs are computed once and reused across ranges.
    """
    if max_cells is None:
        max_cells = MAX_CELLS
    cells: list[Cell] = []

    def decide(
        side: str,
        s: ipaddress.IPv4Network,
        d: ipaddress.IPv4Network,
        snapshot: "Snapshot",
    ) -> Union[_Const, _Split]:
        if cache is None:
            return _decide_rect(s, d, *snapshot)
        return cache.decide(side, s, d, snapshot)

    def rec(s: ipaddress.IPv4Network, d: ipaddress.IPv4Network) -> None:
        if len(cells) >= max_cells:
            raise UnsupportedInput(
                f"address space is fragmented into more than {max_cells} decision "
                "cells; narrow the CIDRs or simplify the policy"
            )
        db = decide("before", s, d, before)
        da = decide("after", s, d, after)
        if isinstance(db, _Const) and isinstance(da, _Const):
            cells.append((s, d, db, da))
            return
        if any(isinstance(x, _Split) and x.dim == "src" for x in (db, da)):
            if s.prefixlen == 32:  # pragma: no cover - unreachable by construction
                raise AssertionError("cannot split a /32 source prefix")
            left, right = s.subnets()
            rec(left, d)
            rec(right, d)
        else:
            if d.prefixlen == 32:  # pragma: no cover - unreachable by construction
                raise AssertionError("cannot split a /32 destination prefix")
            left, right = d.subnets()
            rec(s, left)
            rec(s, right)

    rec(src_net, dst_net)
    return cells


def _addr_count(net: ipaddress.IPv4Network) -> int:
    return 1 << (32 - net.prefixlen)


def _group_cells(
    src_net: ipaddress.IPv4Network,
    dst_net: ipaddress.IPv4Network,
    cells: list[Cell],
) -> dict:
    """Aggregate decision cells of one reported range into the response body."""
    total = _addr_count(src_net) * _addr_count(dst_net)
    changed = 0
    groups: dict[tuple[Result, Result], dict] = {}
    for s, d, db, da in cells:
        if db.result == da.result:
            continue
        count = _addr_count(s) * _addr_count(d)
        key = (db.result, da.result)
        group = groups.get(key)
        if group is None:
            group = groups[key] = {
                "count": 0,
                "example": {
                    "source": str(s.network_address),
                    "destination": str(d.network_address),
                },
                "basis_before": db.basis,
                "basis_after": da.basis,
            }
        group["count"] += count
        changed += count

    ordered = sorted(
        groups.items(),
        key=lambda kv: json.dumps(
            [result_json(kv[0][0]), result_json(kv[0][1])], sort_keys=True
        ),
    )
    return {
        "summary": {
            "source_cidr": str(src_net),
            "destination_cidr": str(dst_net),
            "total_pairs": str(total),
            "changed_pairs": str(changed),
            "unchanged_pairs": str(total - changed),
            "group_count": len(ordered),
        },
        "groups": [
            {
                "before": result_json(key[0]),
                "after": result_json(key[1]),
                "count": str(group["count"]),
                "example": group["example"],
                "basis_before": group["basis_before"],
                "basis_after": group["basis_after"],
            }
            for key, group in ordered
        ],
    }


# ---------------------------------------------------------------------------
# public entry points
# ---------------------------------------------------------------------------

Snapshot = tuple[list[Rule], dict[TableKey, list[Route]]]


def parse_snapshot(rules: Any, routes: Any, label: str) -> Snapshot:
    """Validate a complete snapshot (rules + routes) under one label prefix."""
    return (parse_rules(rules, label), parse_routes(routes, label))


def run_precheck(
    source_cidr: Any,
    destination_cidr: Any,
    before_rules: Any,
    before_routes: Any,
    after_rules: Any,
    after_routes: Any,
) -> dict:
    """Compare two routing snapshots over source_cidr x destination_cidr.

    Returns a dict with a summary and one group per (before, after) result
    combination that actually occurs; only address pairs whose forwarding
    result changes are reported.
    """
    src_net = parse_prefix(source_cidr, "source_cidr")
    dst_net = parse_prefix(destination_cidr, "destination_cidr")
    before = parse_snapshot(before_rules, before_routes, "before")
    after = parse_snapshot(after_rules, after_routes, "after")

    cells = _enumerate_cells(src_net, dst_net, before, after)
    return _group_cells(src_net, dst_net, cells)


def run_batch_precheck(
    before_rules: Any,
    before_routes: Any,
    after_rules: Any,
    after_routes: Any,
    ranges: Any,
) -> dict:
    """Precheck several named source/destination ranges against one snapshot pair.

    The two snapshots are parsed and validated once: if either is unsupported
    the whole batch fails with :class:`UnsupportedInput`.  Every range is then
    answered in submission order, either with the same report ``/precheck``
    would return for it alone or with that range's own error (an invalid CIDR
    or the per-range cell-splitting limit).  A range that exceeds the limit
    does not stop the other, computable ranges from getting full reports.

    A single :class:`DecisionCache` is shared by every range, so within the
    batch each snapshot takes at most one routing decision for any identical
    (source subnet, destination subnet) pair; later occurrences reuse it.
    Only pure decisions are cached, so counts, splitting geometry and the
    reported bases are identical to running each range on its own.
    """
    before = parse_snapshot(before_rules, before_routes, "before")
    after = parse_snapshot(after_rules, after_routes, "after")
    cache = DecisionCache()

    results = []
    for item in ranges:
        source_cidr = item["source_cidr"]
        destination_cidr = item["destination_cidr"]
        result: dict[str, Any] = {
            "name": item["name"],
            "source_cidr": source_cidr,
            "destination_cidr": destination_cidr,
            "report": None,
            "summary": None,
            "groups": None,
            "error": None,
            "error_code": None,
        }
        try:
            src_net = parse_prefix(source_cidr, "source_cidr")
            dst_net = parse_prefix(destination_cidr, "destination_cidr")
        except UnsupportedInput as exc:
            result["error"] = str(exc)
            result["error_code"] = "invalid_cidr"
        else:
            try:
                # The limit is per range, exactly as for a standalone precheck.
                cells = _enumerate_cells(
                    src_net, dst_net, before, after, max_cells=MAX_CELLS, cache=cache
                )
            except UnsupportedInput as exc:
                result["error"] = str(exc)
                result["error_code"] = "too_many_cells"
            else:
                report = _group_cells(src_net, dst_net, cells)
                # A standalone report, plus top-level mirrors for convenience.
                result["report"] = report
                result["summary"] = report["summary"]
                result["groups"] = report["groups"]
        results.append(result)
    # ``ranges`` mirrors ``results`` for callers that key off the submitted
    # field name; both are in submission order.
    return {"results": results, "ranges": results}
