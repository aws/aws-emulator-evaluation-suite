"""describe-services-without-service-code-lists-each-service-once."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "describe-services-without-service-code-lists-each-service-once"
GROUP = "service-metadata"
SERVICES = ["pricing"]

# The Price List Query API has endpoints only in a few Regions; us-east-1 is one of them.
_PRICE_LIST_REGION = "us-east-1"
_SAMPLED = ("AmazonEC2", "AmazonS3", "AmazonDynamoDB")


def _every_service(pricing, ctx) -> list[dict]:
    """Follows NextToken from a request with no ServiceCode until the listing ends."""
    entries: list[dict] = []
    request: dict = {"MaxResults": 100}
    while True:
        page = pricing.describe_services(**request)
        entries.extend(page["Services"])
        token = page.get("NextToken")
        if not token:
            return entries
        left = ctx.time_left()
        left = 900.0 if left is None else left
        assert left > 30, f"listing still had a NextToken after {len(entries)} entries"
        request = {"MaxResults": 100, "NextToken": token}


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeServices with no ServiceCode pages a listing in which no service code repeats and
    which holds AmazonEC2, AmazonS3 and AmazonDynamoDB beside others; each of those three entries
    carries the same attribute names a request naming that service returns.

    Reference: https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_pricing_DescribeServices.html
    """
    pricing = ctx.client("pricing", region=_PRICE_LIST_REGION)

    listed = _every_service(pricing, ctx)
    codes = [entry["ServiceCode"] for entry in listed]
    repeated = sorted({code for code in codes if codes.count(code) > 1})
    assert not repeated, f"service codes listed more than once: {repeated!r}"
    by_code = {entry["ServiceCode"]: entry for entry in listed}
    missing = [code for code in _SAMPLED if code not in by_code]
    assert not missing, f"the full listing of {len(codes)} services lacks {missing!r}"
    assert len(codes) > len(_SAMPLED), f"the full listing held only {codes!r}"

    for code in _SAMPLED:
        single = pricing.describe_services(ServiceCode=code)["Services"]
        assert [s["ServiceCode"] for s in single] == [code], (
            f"DescribeServices(ServiceCode={code!r}) returned {[s['ServiceCode'] for s in single]!r}"
        )
        named = set(single[0]["AttributeNames"])
        assert named, f"{code} has no attribute names in its own entry"
        from_listing = set(by_code[code]["AttributeNames"])
        assert from_listing == named, (
            f"{code}: listing has {sorted(from_listing ^ named)!r} that differ from the named request"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
