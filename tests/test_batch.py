"""Tests for the batched precheck endpoint and its shared-decision engine."""
import ipaddress
import json
import random

import pytest

from app import routing
from app.routing import UnsupportedInput, run_batch_precheck, run_precheck

RULES = [
    {"priority": 0, "src": "all", "table": "local"},
    {"priority": 100, "src": "10.0.0.0/8", "table": "100"},
    {"priority": 32766, "src": "all", "table": "main"},
]
BEFORE_ROUTES = [
    {"dst": "default", "gateway": "192.0.2.1", "dev": "eth0", "table": "main"},
    {"dst": "default", "gateway": "198.51.100.1", "dev": "eth1", "table": "100"},
]
AFTER_ROUTES = [
    {"dst": "default", "gateway": "192.0.2.1", "dev": "eth0", "table": "main"},
    {"dst": "default", "gateway": "203.0.113.1", "dev": "eth2", "table": "100"},
    {"dst": "198.51.100.128/25", "type": "blackhole", "table": "100"},
]


def range_of(name, src, dst):
    return {"name": name, "source_cidr": src, "destination_cidr": dst}


def batch(ranges, before=None, after=None):
    return run_batch_precheck(
        RULES,
        BEFORE_ROUTES if before is None else before,
        RULES,
        AFTER_ROUTES if after is None else after,
        ranges,
    )


def standalone(src, dst):
    return run_precheck(src, dst, RULES, BEFORE_ROUTES, RULES, AFTER_ROUTES)


# ---------------------------------------------------------------------------
# reports match one-at-a-time prechecks
# ---------------------------------------------------------------------------

def test_each_range_matches_standalone_precheck():
    ranges = [
        range_of("office", "10.0.0.0/8", "198.51.100.0/24"),
        range_of("monitoring", "10.20.0.0/16", "198.51.100.0/25"),
        range_of("overlap", "10.0.0.0/12", "198.51.100.128/25"),
        range_of("outside", "172.16.0.0/12", "203.0.113.0/24"),
    ]
    body = batch(ranges)
    assert [r["name"] for r in body["results"]] == [r["name"] for r in ranges]
    for submitted, result in zip(ranges, body["results"]):
        assert result.get("error") is None
        expected = standalone(submitted["source_cidr"], submitted["destination_cidr"])
        assert result["report"] == expected


def test_submission_order_is_preserved():
    ranges = [
        range_of("third", "10.0.0.0/10", "198.51.100.0/24"),
        range_of("first", "10.0.0.0/8", "198.51.100.0/24"),
        range_of("second", "10.128.0.0/9", "198.51.100.0/25"),
    ]
    body = batch(ranges)
    assert [r["name"] for r in body["results"]] == ["third", "first", "second"]


def test_examples_stay_inside_their_own_range_and_basis_matches_side():
    ranges = [
        range_of("a", "10.0.0.0/9", "198.51.100.0/24"),
        range_of("b", "10.128.0.0/9", "198.51.100.0/24"),
    ]
    for result in batch(ranges)["results"]:
        report = result["report"]
        src_net = ipaddress.IPv4Network(result["source_cidr"])
        dst_net = ipaddress.IPv4Network(result["destination_cidr"])
        for group in report["groups"]:
            example_src = ipaddress.IPv4Address(group["example"]["source"])
            example_dst = ipaddress.IPv4Address(group["example"]["destination"])
            assert example_src in src_net
            assert example_dst in dst_net
            # The two bases describe the same example pair's two lookups.
            for side in ("basis_before", "basis_after"):
                basis = group[side]
                if basis["route_type"] == "no_route":
                    continue
                assert ipaddress.IPv4Address(basis["gateway"]) if basis.get(
                    "gateway"
                ) else True
                # A unicast decision only applies when that next hop's prefix
                # covers the example destination; the basis records it.
                assert ipaddress.IPv4Network(basis["route_prefix"]).overlaps(dst_net)


# ---------------------------------------------------------------------------
# one routing decision per side per identical subnet combination
# ---------------------------------------------------------------------------

def test_identical_subnet_pairs_decide_once_per_snapshot(monkeypatch):
    calls = []

    def counting_decide(src, dst, rules, tables):
        calls.append((id(tables), str(src), str(dst)))
        return original(src, dst, rules, tables)

    original = routing._decide_rect
    monkeypatch.setattr(routing, "_decide_rect", counting_decide)

    # All three ranges share 198.51.100.0/25 as a destination (some exactly,
    # some as a /24 split into it) and overlap on the source side too.
    ranges = [
        range_of("office", "10.0.0.0/8", "198.51.100.0/24"),
        range_of("monitoring", "10.20.0.0/16", "198.51.100.0/25"),
        range_of("edge", "10.0.0.0/9", "198.51.100.0/24"),
    ]
    batch(ranges)

    seen = set()
    for key in calls:
        assert key not in seen, f"recomputed decision for {key}"
        seen.add(key)


def test_cache_does_not_change_results():
    ranges = [
        range_of("one", "0.0.0.0/0", "0.0.0.0/0"),
        range_of("two", "10.0.0.0/8", "198.51.100.0/24"),
    ]
    body = batch(ranges)
    for submitted, result in zip(ranges, body["results"]):
        assert result["report"] == standalone(
            submitted["source_cidr"], submitted["destination_cidr"]
        )


def test_duplicate_ranges_both_get_full_reports():
    duplicate = range_of("same", "10.0.0.0/8", "198.51.100.0/24")
    results = batch([duplicate, dict(duplicate, name="same-again")])["results"]
    expected = standalone("10.0.0.0/8", "198.51.100.0/24")
    assert results[0]["report"] == expected
    assert results[1]["report"] == expected


def test_host_bits_are_normalized_like_standalone():
    submitted = range_of("hosts", "10.1.2.3/8", "198.51.100.7/24")
    report = batch([submitted, range_of("other", "10.0.0.0/9", "198.51.100.0/25")])[
        "results"
    ][0]["report"]
    assert report == standalone("10.1.2.3/8", "198.51.100.7/24")
    assert report["summary"]["source_cidr"] == "10.0.0.0/8"
    assert report["summary"]["destination_cidr"] == "198.51.100.0/24"


# ---------------------------------------------------------------------------
# per-range errors while other ranges still report
# ---------------------------------------------------------------------------

def test_invalid_cidr_only_fails_that_range():
    ranges = [
        range_of("good", "10.0.0.0/8", "198.51.100.0/24"),
        range_of("bad", "10.0.0.0/33", "198.51.100.0/24"),
        range_of("also-good", "10.0.0.0/16", "198.51.100.0/25"),
    ]
    results = batch(ranges)["results"]
    assert results[0]["report"] == standalone("10.0.0.0/8", "198.51.100.0/24")
    assert results[1].get("report") is None
    assert results[1]["error_code"] == "invalid_cidr"
    assert "10.0.0.0/33" in results[1]["error"]
    assert results[2]["report"] == standalone("10.0.0.0/16", "198.51.100.0/25")


def test_invalid_cidr_does_not_poison_later_ranges():
    results = batch(
        [range_of("bad", "not-an-ip", "198.51.100.0/24"),
         range_of("good", "10.0.0.0/8", "198.51.100.0/24")]
    )["results"]
    assert results[0]["error_code"] == "invalid_cidr"
    assert results[1].get("report") == standalone("10.0.0.0/8", "198.51.100.0/24")


def test_wide_range_limit_does_not_hide_narrow_reports(monkeypatch):
    monkeypatch.setattr(routing, "MAX_CELLS", 1)
    wide = range_of("wide", "10.0.0.0/8", "198.51.100.0/24")
    narrow = range_of("narrow", "10.0.0.0/8", "198.51.100.0/28")
    results = batch([wide, narrow])["results"]

    assert results[0].get("report") is None
    assert results[0]["error_code"] == "too_many_cells"
    assert results[1].get("report") == standalone("10.0.0.0/8", "198.51.100.0/28")
    # The narrow report is complete, not truncated.
    assert results[1]["report"]["summary"]["changed_pairs"] == str(2**24 * 16)


def test_batch_limit_matches_standalone_limit(monkeypatch):
    monkeypatch.setattr(routing, "MAX_CELLS", 1)
    src, dst = "10.0.0.0/8", "198.51.100.0/24"
    with pytest.raises(UnsupportedInput) as standalone_exc:
        standalone(src, dst)
    result = batch([range_of("wide", src, dst),
                    range_of("narrow", "10.0.0.0/8", "198.51.100.0/28")])["results"][0]
    assert result["error"] == str(standalone_exc.value)


# ---------------------------------------------------------------------------
# shared snapshot failure fails the whole batch
# ---------------------------------------------------------------------------

def test_shared_before_snapshot_failure_raises():
    with pytest.raises(UnsupportedInput, match="prohibit"):
        batch(
            [range_of("a", "10.0.0.0/8", "198.51.100.0/24"),
             range_of("b", "10.0.0.0/9", "198.51.100.0/24")],
            before=[{"dst": "default", "type": "prohibit", "table": "main"}],
        )


def test_shared_after_snapshot_failure_raises():
    with pytest.raises(UnsupportedInput, match="nexthops"):
        batch(
            [range_of("a", "10.0.0.0/8", "198.51.100.0/24"),
             range_of("b", "10.0.0.0/9", "198.51.100.0/24")],
            after=[{"dst": "default", "nexthops": [{"dev": "eth0"}], "table": "main"}],
        )


def test_bad_rule_in_shared_snapshot_raises():
    with pytest.raises(UnsupportedInput, match="fwmark"):
        run_batch_precheck(
            [{"priority": 1, "fwmark": "0x1", "table": "100"}], [],
            RULES, AFTER_ROUTES,
            [range_of("a", "10.0.0.0/8", "198.51.100.0/24"),
             range_of("b", "10.0.0.0/9", "198.51.100.0/24")],
        )


# ---------------------------------------------------------------------------
# randomized consistency with per-range standalone prechecks
# ---------------------------------------------------------------------------

def random_policy(rng):
    tables = ["main", "100", "200"]
    rules = [{"priority": 0, "src": "all", "table": "local"}]
    for prio in sorted(rng.sample(range(100, 1000, 100), k=rng.randint(1, 3))):
        rule = {"priority": prio, "table": rng.choice(tables)}
        if rng.random() < 0.5:
            rule["src"] = rng.choice(["10.0.0.0/9", "10.0.0.0/10", "10.0.0.0/8"])
        if rng.random() < 0.3:
            rule["dst"] = rng.choice(["192.0.2.0/25", "192.0.2.0/24"])
        rules.append(rule)
    routes = []
    used = set()
    for table in tables:
        for _ in range(rng.randint(0, 4)):
            prefix = rng.choice(
                ["0.0.0.0/0", "192.0.2.0/24", "192.0.2.0/25",
                 "192.0.2.128/25", "192.0.2.0/26"]
            )
            if (table, prefix) in used:
                continue
            used.add((table, prefix))
            kind = rng.random()
            if kind < 0.6:
                route = {"dst": prefix, "table": table,
                         "dev": rng.choice(["eth0", "eth1"])}
                if rng.random() < 0.5:
                    route["gateway"] = rng.choice(["203.0.113.1", "203.0.113.2"])
                routes.append(route)
            elif kind < 0.8:
                routes.append({"dst": prefix, "table": table, "type": "throw"})
            else:
                routes.append({"dst": prefix, "table": table, "type": "blackhole"})
    return rules, routes


def brute_lookup(src_ip, dst_ip, rules, tables):
    """Independent per-address lookup used as the oracle for example pairs."""
    for rule in sorted(rules, key=lambda r: r.priority):
        if src_ip in rule.src and dst_ip in rule.dst:
            best = None
            for route in tables.get(rule.table, []):
                if dst_ip in route.prefix and (
                    best is None or route.prefix.prefixlen > best.prefix.prefixlen
                ):
                    best = route
            if best is None or best.rtype == "throw":
                continue
            if best.rtype == "blackhole":
                return ("blackhole",), best
            return ("unicast", best.dev, best.gateway), best
    return ("no_route",), None


def result_tuple(value):
    if value["type"] == "unicast":
        return ("unicast", value["dev"], value["gateway"])
    return (value["type"],)


def basis_tuple(basis):
    if basis["route_type"] == "no_route":
        return ("no_route",)
    if basis["route_type"] == "blackhole":
        return ("blackhole",)
    return ("unicast", basis["dev"], basis["gateway"])


def test_batch_matches_standalone_on_random_policies():
    rng = random.Random(20261122)
    pool = ["10.0.0.0/8", "10.0.0.0/9", "10.128.0.0/9", "10.0.0.0/10",
            "10.64.0.0/10", "172.16.0.0/12", "0.0.0.0/0"]
    dst_pool = ["192.0.2.0/24", "192.0.2.0/25", "192.0.2.128/25",
                "192.0.2.0/26", "192.0.2.64/26", "0.0.0.0/0"]
    for _ in range(40):
        rules_b, routes_b = random_policy(rng)
        rules_a, routes_a = random_policy(rng)
        parsed_b = (routing.parse_rules(rules_b, "before"),
                    routing.parse_routes(routes_b, "before"))
        parsed_a = (routing.parse_rules(rules_a, "after"),
                    routing.parse_routes(routes_a, "after"))
        ranges = [
            range_of(f"r{i}", rng.choice(pool), rng.choice(dst_pool))
            for i in range(rng.randint(2, 8))
        ]
        body = run_batch_precheck(rules_b, routes_b, rules_a, routes_a, ranges)
        assert len(body["results"]) == len(ranges)
        for submitted, result in zip(ranges, body["results"]):
            expected = run_precheck(
                submitted["source_cidr"], submitted["destination_cidr"],
                rules_b, routes_b, rules_a, routes_a,
            )
            assert result.get("report") == expected
            assert result.get("summary") == expected["summary"]
            assert result.get("groups") == expected["groups"]
            assert result.get("error") is None

            src_net = ipaddress.IPv4Network(submitted["source_cidr"])
            dst_net = ipaddress.IPv4Network(submitted["destination_cidr"])
            for group in result["report"]["groups"]:
                example_src = ipaddress.IPv4Address(group["example"]["source"])
                example_dst = ipaddress.IPv4Address(group["example"]["destination"])
                # The example pair belongs to this range ...
                assert example_src in src_net
                assert example_dst in dst_net
                # ... and both side bases describe that exact pair.
                (before_tuple, before_route) = brute_lookup(
                    example_src, example_dst, *parsed_b
                )
                (after_tuple, after_route) = brute_lookup(
                    example_src, example_dst, *parsed_a
                )
                assert before_tuple == result_tuple(group["before"])
                assert after_tuple == result_tuple(group["after"])
                assert before_tuple != after_tuple
                assert basis_tuple(group["basis_before"]) == before_tuple
                assert basis_tuple(group["basis_after"]) == after_tuple
                if before_route is not None:
                    assert group["basis_before"]["route_prefix"] == str(
                        before_route.prefix
                    )
                if after_route is not None:
                    assert group["basis_after"]["route_prefix"] == str(
                        after_route.prefix
                    )


# ---------------------------------------------------------------------------
# API surface
# ---------------------------------------------------------------------------

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402

client = TestClient(app)


def api_payload(ranges):
    # Defensive copies: some tests append unsupported routes to the payload.
    return {
        "before": {"rules": [dict(r) for r in RULES],
                   "routes": [dict(r) for r in BEFORE_ROUTES]},
        "after": {"rules": [dict(r) for r in RULES],
                  "routes": [dict(r) for r in AFTER_ROUTES]},
        "ranges": ranges,
    }


def test_api_batch_happy_path():
    ranges = [
        range_of("office", "10.0.0.0/8", "198.51.100.0/24"),
        range_of("monitoring", "10.20.0.0/16", "198.51.100.0/25"),
    ]
    resp = client.post("/precheck/batch", json=api_payload(ranges))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert [r["name"] for r in body["results"]] == ["office", "monitoring"]
    for submitted, result in zip(ranges, body["results"]):
        single = client.post("/precheck", json={
            "source_cidr": submitted["source_cidr"],
            "destination_cidr": submitted["destination_cidr"],
            "before": {"rules": RULES, "routes": BEFORE_ROUTES},
            "after": {"rules": RULES, "routes": AFTER_ROUTES},
        })
        assert single.status_code == 200
        assert result["report"] == single.json()


def test_api_batch_range_error_is_reported_in_place():
    ranges = [
        range_of("bad", "10.0.0.0/33", "198.51.100.0/24"),
        range_of("good", "10.0.0.0/8", "198.51.100.0/24"),
    ]
    resp = client.post("/precheck/batch", json=api_payload(ranges))
    assert resp.status_code == 200, resp.text
    bad, good = resp.json()["results"]
    assert bad["error_code"] == "invalid_cidr"
    assert bad.get("report") is None
    assert good["report"]["summary"]["changed_pairs"] == str(2**32)


def test_api_batch_shared_snapshot_error_returns_400():
    payload = api_payload([
        range_of("a", "10.0.0.0/8", "198.51.100.0/24"),
        range_of("b", "10.0.0.0/9", "198.51.100.0/24"),
    ])
    payload["after"]["routes"].append(
        {"dst": "203.0.113.0/24", "type": "unreachable", "table": "main"}
    )
    resp = client.post("/precheck/batch", json=payload)
    assert resp.status_code == 400
    assert "unreachable" in resp.json()["detail"]


@pytest.mark.parametrize("count", [0, 1, 9])
def test_api_batch_requires_2_to_8_ranges(count):
    ranges = [
        range_of(f"r{i}", "10.0.0.0/8", "198.51.100.0/24") for i in range(count)
    ]
    resp = client.post("/precheck/batch", json=api_payload(ranges))
    assert resp.status_code == 422


def test_api_batch_rejects_blank_name():
    resp = client.post("/precheck/batch", json=api_payload([
        range_of("  ", "10.0.0.0/8", "198.51.100.0/24"),
        range_of("b", "10.0.0.0/9", "198.51.100.0/24"),
    ]))
    assert resp.status_code == 422


def test_api_single_precheck_still_works():
    resp = client.post("/precheck", json={
        "source_cidr": "10.0.0.0/8",
        "destination_cidr": "198.51.100.0/24",
        "before": {"rules": RULES, "routes": BEFORE_ROUTES},
        "after": {"rules": RULES, "routes": AFTER_ROUTES},
    })
    assert resp.status_code == 200
    assert resp.json()["summary"]["changed_pairs"] == str(2**32)


def test_api_batch_example_present_in_openapi():
    schema = client.get("/openapi.json").json()
    assert "/precheck/batch" in schema["paths"]
    assert "/precheck" in schema["paths"]
    example = schema["components"]["schemas"]["BatchPrecheckRequest"]["examples"][0]
    assert len(example["ranges"]) >= 2
