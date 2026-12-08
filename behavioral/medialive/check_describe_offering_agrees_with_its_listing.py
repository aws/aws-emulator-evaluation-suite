"""describe-offering-agrees-with-its-listing."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "describe-offering-agrees-with-its-listing"
GROUP = "offerings"
SERVICES = ["medialive"]

_FIELDS = (
    "Arn", "OfferingId", "OfferingDescription", "OfferingType", "Duration", "DurationUnits",
    "FixedPrice", "UsagePrice", "CurrencyCode", "Region", "ResourceSpecification",
)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeOffering of each of the four lowest-id channel offerings ListOfferings returns
    carries the same ARN, terms, prices and resource specification as its listing, and its ARN
    ends in its id.
    """
    ml = ctx.client("medialive")
    listed = [
        o for page in ml.get_paginator("list_offerings").paginate(ResourceType="CHANNEL")
        for o in page["Offerings"]
    ]
    assert listed, "ListOfferings(ResourceType=CHANNEL) returned no offerings"

    for offering in sorted(listed, key=lambda o: o["OfferingId"])[:4]:
        oid = offering["OfferingId"]
        assert isinstance(oid, str) and oid.isdigit(), f"listed OfferingId {oid!r} is not digits"
        absent = [f for f in _FIELDS if offering.get(f) is None]
        assert absent == [], f"listed offering {oid} carries no {absent!r}"
        got = ml.describe_offering(OfferingId=oid)
        diff = {f: (offering.get(f), got.get(f)) for f in _FIELDS if offering.get(f) != got.get(f)}
        assert diff == {}, f"offering {oid}: listing vs describe differ in {diff!r}"
        assert got["Arn"].split(":")[2:4] == ["medialive", ctx.region], (
            f"offering ARN {got['Arn']!r} is not a medialive ARN in {ctx.region!r}"
        )
        assert got["Arn"].endswith(f":offering:{oid}"), (
            f"offering ARN {got['Arn']!r} does not end in :offering:{oid}"
        )
        assert got["ResourceSpecification"]["ResourceType"] == "CHANNEL", (
            f"offering {oid} describes resource type "
            f"{got['ResourceSpecification'].get('ResourceType')!r}, listed under CHANNEL"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
