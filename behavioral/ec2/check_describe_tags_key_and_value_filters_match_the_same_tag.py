"""describe-tags-key-and-value-filters-match-the-same-tag."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-tags-key-and-value-filters-match-the-same-tag"
GROUP = "tagging"
SERVICES = ["ec2"]


def _teardown(undo, *gone_codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _options_set(ec2, label: str, extra: dict[str, str]) -> str:
    pairs = {"sim2real": CHECK, "Name": label, **extra}
    return ec2.create_dhcp_options(
        DhcpConfigurations=[{"Key": "domain-name", "Values": ["example.com"]}],
        TagSpecifications=[{
            "ResourceType": "dhcp-options",
            "Tags": [{"Key": k, "Value": v} for k, v in pairs.items()],
        }],
    )["DhcpOptions"]["DhcpOptionsId"]


def _rows(ec2, owned: list[str], filters: list[dict]) -> set[tuple[str, str, str, str]]:
    """Every (resource id, type, key, value) DescribeTags returns for the owned ids and filters."""
    found = set()
    pages = ec2.get_paginator("describe_tags").paginate(
        Filters=[{"Name": "resource-id", "Values": owned}, *filters]
    )
    for page in pages:
        for t in page["Tags"]:
            found.add((t["ResourceId"], t["ResourceType"], t["Key"], t["Value"]))
    return found


def _settled(ctx, read, want, what: str):
    """Poll ``read()`` until it equals ``want``; tags are eventually consistent."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 20.0))
    end = time.monotonic() + cap
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > end:
            raise AssertionError(f"{what}: expected {sorted(want)!r}, last read {sorted(got)!r}")
        time.sleep(1.0)


def _key(name: str, *values: str) -> list[dict]:
    return [{"Name": "key", "Values": [name]}, {"Name": "value", "Values": list(values)}]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeTags ANDs a key filter with a value filter on the same tag, ORs values within one
    filter, matches values case-sensitively, and an empty value filter finds an empty-valued tag.
    """
    ec2 = ctx.client("ec2")
    first = _options_set(ec2, ctx.unique_name("sim2real-tagfilt-a-"),
                         {"tier": "gold", "owner": "data", "marker": ""})
    ctx.on_cleanup(_teardown(lambda: ec2.delete_dhcp_options(DhcpOptionsId=first),
                             "InvalidDhcpOptionID.NotFound"))
    second = _options_set(ec2, ctx.unique_name("sim2real-tagfilt-b-"),
                          {"tier": "silver", "owner": "data"})
    ctx.on_cleanup(_teardown(lambda: ec2.delete_dhcp_options(DhcpOptionsId=second),
                             "InvalidDhcpOptionID.NotFound"))
    owned = [first, second]
    kind = "dhcp-options"

    _settled(ctx, lambda: _rows(ec2, owned, [{"Name": "key", "Values": ["tier"]}]),
             {(first, kind, "tier", "gold"), (second, kind, "tier", "silver")},
             "a key filter alone should return that key on both resources")

    _settled(ctx, lambda: _rows(ec2, owned, _key("tier", "gold")),
             {(first, kind, "tier", "gold")},
             "key tier with value gold should return only the first resource's tier tag")

    _settled(ctx, lambda: _rows(ec2, owned, _key("owner", "data")),
             {(first, kind, "owner", "data"), (second, kind, "owner", "data")},
             "key owner with value data should return the owner tag of both resources")

    _settled(ctx, lambda: _rows(ec2, owned, _key("tier", "gold", "silver")),
             {(first, kind, "tier", "gold"), (second, kind, "tier", "silver")},
             "two values in one value filter should match either value")

    crossed = _rows(ec2, owned, _key("owner", "gold"))
    assert crossed == set(), (
        f"key owner with value gold must match no tag, since gold is only a tier value: "
        f"{sorted(crossed)!r}"
    )
    cased = _rows(ec2, owned, _key("tier", "Gold"))
    assert cased == set(), f"tag values are case-sensitive, yet Gold matched {sorted(cased)!r}"

    _settled(ctx, lambda: _rows(ec2, owned, _key("marker", "")),
             {(first, kind, "marker", "")},
             "an empty value filter should return the tag whose value is empty")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
