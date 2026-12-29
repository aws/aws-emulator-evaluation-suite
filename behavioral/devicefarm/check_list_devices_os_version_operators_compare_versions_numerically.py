"""list-devices-os-version-operators-compare-versions-numerically."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "list-devices-os-version-operators-compare-versions-numerically"
GROUP = "device-filters"
SERVICES = ["devicefarm"]


def _version_key(os_version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in os_version.split("."))


def _select(df, filters: list[dict]) -> dict[str, str]:
    """Every device the filters select, as arn -> os version, across all pages."""
    found: dict[str, str] = {}
    for page in df.get_paginator("list_devices").paginate(filters=filters):
        for device in page["devices"]:
            found[device["arn"]] = device["os"]
    return found


def _grade_platform(df, platform: str) -> bool:
    """Grade every OS_VERSION operator; True when the pivot's numeric and string orders differ."""
    scope = [{"attribute": "PLATFORM", "operator": "EQUALS", "values": [platform]}]
    every = _select(df, scope)
    distinct = sorted(set(every.values()), key=_version_key)
    assert len(distinct) >= 3, (
        f"{platform} devices carry {distinct!r}; at least three OS versions are needed"
    )
    # A pivot where numeric and string order disagree tells the two comparisons apart.
    split = [
        v for v in distinct
        if {a for a, w in every.items() if _version_key(w) > _version_key(v)}
        != {a for a, w in every.items() if w > v}
    ]
    pool = split or distinct
    pivot = pool[len(pool) // 2]
    other = distinct[0]
    pk = _version_key(pivot)

    def by_os(op: str, values: list[str]) -> dict[str, str]:
        clause = {"attribute": "OS_VERSION", "operator": op, "values": values}
        return _select(df, scope + [clause])

    expected = {
        "EQUALS": {a for a, v in every.items() if v == pivot},
        "GREATER_THAN": {a for a, v in every.items() if _version_key(v) > pk},
        "GREATER_THAN_OR_EQUALS": {a for a, v in every.items() if _version_key(v) >= pk},
        "LESS_THAN": {a for a, v in every.items() if _version_key(v) < pk},
        "LESS_THAN_OR_EQUALS": {a for a, v in every.items() if _version_key(v) <= pk},
    }
    for op, want in expected.items():
        got = by_os(op, [pivot])
        assert set(got) == want, (
            f"{platform} OS_VERSION {op} {pivot!r}: selected versions "
            f"{sorted(set(got.values()), key=_version_key)!r}; "
            f"{len(set(got) - want)} unexpected, {len(want - set(got))} missing"
        )

    pair = [other, pivot]
    inside = {a for a, v in every.items() if v in pair}
    got_in = by_os("IN", pair)
    assert set(got_in) == inside, (
        f"{platform} OS_VERSION IN {pair!r} selected versions {sorted(set(got_in.values()))!r}"
    )
    got_not_in = by_os("NOT_IN", pair)
    assert set(got_not_in) == set(every) - inside, (
        f"{platform} OS_VERSION NOT_IN {pair!r} selected versions "
        f"{sorted(set(got_not_in.values()))!r}"
    )
    assert expected["GREATER_THAN"] | expected["LESS_THAN_OR_EQUALS"] == set(every), (
        f"{platform}: GREATER_THAN and LESS_THAN_OR_EQUALS {pivot!r} do not cover every device"
    )
    return bool(split)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListDevices OS_VERSION filters with EQUALS, the four ordering operators, IN and NOT_IN
    select exactly the devices whose version compares that way, segment by segment as numbers
    (9 is less than 10).

    Reference: https://docs.aws.amazon.com/devicefarm/latest/APIReference/API_ListDevices.html
    """
    df = ctx.client("devicefarm")
    split = [p for p in ("ANDROID", "IOS") if _grade_platform(df, p)]
    assert split, "no platform carries two OS versions whose numeric and string order differ"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
