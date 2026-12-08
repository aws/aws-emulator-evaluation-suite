"""ip-ranges-json-publishes-valid-cidr-prefixes-with-their-region-and-service."""
from __future__ import annotations

import datetime
import ipaddress
import re

import requests

from behavioral_harness import tags

CHECK = "ip-ranges-json-publishes-valid-cidr-prefixes-with-their-region-and-service"
GROUP = "network"
SERVICES = ["rds"]

_CREATE_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{2}-[0-9]{2}-[0-9]{2}")
_PREFIX_FIELDS = {"region", "service", "network_border_group"}
_SERVICE_CODE = re.compile(r"[A-Z][A-Z0-9_]*")


def _check_prefixes(entries: list, cidr_key: str, version: int) -> dict[str, set[str]]:
    """Every entry carries its CIDR and the three label fields, the CIDR parses as that family and
    the service is a code; returns the service codes listed under each Region."""
    services: dict[str, set[str]] = {}
    for entry in entries:
        assert {cidr_key} | _PREFIX_FIELDS <= set(entry), (
            f"a {cidr_key} entry has fields {sorted(entry)!r}"
        )
        net = ipaddress.ip_network(entry[cidr_key])
        assert net.version == version, f"{entry[cidr_key]!r} is IPv{net.version}"
        for field in _PREFIX_FIELDS:
            assert isinstance(entry[field], str) and entry[field], (
                f"{entry[cidr_key]!r} has {field} {entry[field]!r}"
            )
        assert _SERVICE_CODE.fullmatch(entry["service"]), (
            f"{entry[cidr_key]!r} has service {entry['service']!r}, not a service code"
        )
        services.setdefault(entry["region"], set()).add(entry["service"])
    return services


@tags("axis:happy-path", "cap:c5", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """ip-ranges.json states its publication time as epoch syncToken and UTC createDate alike, and
    lists IPv4 and IPv6 prefixes whose CIDRs parse, each with its Region, service code and border
    group, with AMAZON ranges for this Region and every source Region RDS replicates from.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-syntax.html
    """
    # side-channel: the published range file is the subject; customers fetch it by its documented URL.
    resp = requests.get(
        ctx.service_url("https://ip-ranges.amazonaws.com") + "/ip-ranges.json",
        verify=ctx.http_verify, timeout=60,
    )
    assert resp.status_code == 200, f"ip-ranges.json answered {resp.status_code}"
    doc = resp.json()
    assert {"syncToken", "createDate", "prefixes", "ipv6_prefixes"} <= set(doc), (
        f"top-level fields are {sorted(doc)!r}"
    )
    assert isinstance(doc["syncToken"], str) and doc["syncToken"].isdigit(), (
        f"syncToken is {doc['syncToken']!r}"
    )
    assert _CREATE_DATE.fullmatch(doc["createDate"]), f"createDate is {doc['createDate']!r}"
    # Both fields state the publication time: syncToken in epoch seconds, createDate in UTC.
    published = datetime.datetime.fromtimestamp(int(doc["syncToken"]), datetime.timezone.utc)
    assert published.strftime("%Y-%m-%d-%H-%M-%S") == doc["createDate"], (
        f"syncToken {doc['syncToken']!r} is {published:%Y-%m-%d-%H-%M-%S} UTC, "
        f"but createDate is {doc['createDate']!r}"
    )

    v4 = _check_prefixes(doc["prefixes"], "ip_prefix", 4)
    v6 = _check_prefixes(doc["ipv6_prefixes"], "ipv6_prefix", 6)
    assert "AMAZON" in v6.get(ctx.region, set()), (
        f"no AMAZON IPv6 prefix names {ctx.region!r}; {len(v6)} Region(s) list IPv6 prefixes"
    )

    rds = ctx.client("rds")
    sources = {
        r["RegionName"]
        for page in rds.get_paginator("describe_source_regions").paginate()
        for r in page["SourceRegions"]
    }
    assert sources, "DescribeSourceRegions lists no source Region"
    unlisted = sorted(r for r in sources | {ctx.region} if "AMAZON" not in v4.get(r, set()))
    assert not unlisted, f"no AMAZON IPv4 prefix names the Region(s) {unlisted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
