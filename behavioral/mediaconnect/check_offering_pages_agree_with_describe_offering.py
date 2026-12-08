"""offering-pages-agree-with-describe-offering."""
from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "offering-pages-agree-with-describe-offering"
GROUP = "reference-data"
SERVICES = ["mediaconnect"]

# The model enums PriceUnits, DurationUnits and ResourceType.
_PRICE_UNITS = ("HOURLY",)
_DURATION_UNITS = ("MONTHS",)
_RESOURCE_TYPES = ("Mbps_Outbound_Bandwidth",)
_ARN = re.compile(r"^arn:aws[a-zA-Z-]*:mediaconnect:(?P<region>[a-z0-9-]+):offering:(?P<id>[0-9]+)$")


def _whole_listing(mc) -> list:
    """Every offering one ListOfferings page of the largest size holds."""
    page = mc.list_offerings(MaxResults=1000)
    assert "NextToken" not in page, f"a 1000-offering page still carried nextToken {page['NextToken']!r}"
    return page["Offerings"]


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A one-offering page holds one offering of the full listing and returns a non-empty
    nextToken, and DescribeOffering returns every listed offering unchanged, its units in the model enums.

    Reference: https://docs.aws.amazon.com/mediaconnect/latest/ug/reservations.html
    """
    mc = ctx.client("mediaconnect")

    whole = _whole_listing(mc)
    by_arn = {o["OfferingArn"]: o for o in whole}
    assert len(by_arn) >= 2, f"expected several offerings in {ctx.region}, got {sorted(by_arn)!r}"
    assert len(by_arn) == len(whole), f"the full listing repeated an offering: {sorted(by_arn)!r}"

    first = mc.list_offerings(MaxResults=1)
    assert len(first["Offerings"]) == 1, f"a one-offering page held {len(first['Offerings'])} offerings"
    assert first["Offerings"][0] in whole, f"the one-offering page held {first['Offerings'][0]!r}, not listed in full"
    assert first.get("NextToken"), f"a one-offering page of {len(whole)} offerings carried no nextToken: {first!r}"

    for arn, listed in sorted(by_arn.items()):
        m = _ARN.match(arn)
        assert m and m.group("region") == ctx.region, f"offering ARN {arn!r} is not an offering ARN in {ctx.region}"
        described = mc.describe_offering(OfferingArn=arn)["Offering"]
        assert described == listed, f"DescribeOffering returned {described!r}, ListOfferings {listed!r}"
        assert re.fullmatch(r"[A-Z]{3}", listed["CurrencyCode"]), (
            f"offering currency {listed['CurrencyCode']!r} is not a three-letter currency code"
        )
        assert re.fullmatch(r"[0-9]+(\.[0-9]+)?", listed["PricePerUnit"]), (
            f"offering price {listed['PricePerUnit']!r} is not a decimal amount"
        )
        assert isinstance(listed["Duration"], int) and listed["Duration"] > 0, (
            f"offering duration {listed['Duration']!r} is not a positive integer"
        )
        assert isinstance(listed["OfferingDescription"], str) and listed["OfferingDescription"], (
            f"offering description {listed['OfferingDescription']!r} is empty"
        )
        spec = listed["ResourceSpecification"]
        assert isinstance(spec["ReservedBitrate"], int) and spec["ReservedBitrate"] > 0, (
            f"reserved bitrate {spec['ReservedBitrate']!r} is not a positive integer"
        )
        assert listed["PriceUnits"] in _PRICE_UNITS, f"price units {listed['PriceUnits']!r} not in {_PRICE_UNITS}"
        assert listed["DurationUnits"] in _DURATION_UNITS, (
            f"duration units {listed['DurationUnits']!r} not in {_DURATION_UNITS}"
        )
        assert spec["ResourceType"] in _RESOURCE_TYPES, (
            f"resource type {spec['ResourceType']!r} not in {_RESOURCE_TYPES}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
