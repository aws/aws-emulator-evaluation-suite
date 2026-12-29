"""list-price-lists-unissued-next-token-rejected."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-price-lists-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["pricing"]

# The Price List Query API is served from a few Regions only; us-east-1 is one of them.
_QUERY_REGION = "us-east-1"
_ARN = re.compile(r"arn:[A-Za-z0-9-]{1,62}:pricing:::price-list/[A-Za-z0-9+_/.-]{1,1023}")


def _refusal(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListPriceLists refuses a NextToken it never issued with InvalidNextTokenException, while the
    token it issued for the same query pages on to a different price list.

    Reference: https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_pricing_ListPriceLists.html
    """
    pricing = ctx.client("pricing", region=_QUERY_REGION)
    query = {
        "ServiceCode": "AmazonEC2",
        "CurrencyCode": "USD",
        "EffectiveDate": datetime.now(timezone.utc),
        "MaxResults": 1,
    }

    first = pricing.list_price_lists(**query)
    assert len(first["PriceLists"]) == 1, f"MaxResults=1 returned {len(first['PriceLists'])} lists"
    first_arn = first["PriceLists"][0]["PriceListArn"]
    assert _ARN.fullmatch(first_arn), f"price list ARN has an unexpected shape: {first_arn!r}"
    issued = first.get("NextToken")
    assert isinstance(issued, str) and issued, (
        f"an all-Regions EC2 listing at one per page issued no NextToken: {issued!r}"
    )

    forged = "sim2real-token-never-issued"
    code, message = _refusal(lambda: pricing.list_price_lists(**query, NextToken=forged))
    assert (code, message) == ("InvalidNextTokenException", "NextToken is invalid. "), (
        f"an unissued NextToken gave {(code, message)!r}"
    )

    second = pricing.list_price_lists(**query, NextToken=issued)
    assert len(second["PriceLists"]) == 1, (
        f"the issued token's page held {len(second['PriceLists'])} lists, expected 1"
    )
    second_arn = second["PriceLists"][0]["PriceListArn"]
    assert _ARN.fullmatch(second_arn), f"second page ARN has an unexpected shape: {second_arn!r}"
    assert second_arn != first_arn, "the issued NextToken returned the first page's price list again"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
