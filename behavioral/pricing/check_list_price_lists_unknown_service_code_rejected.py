"""list-price-lists-unknown-service-code-rejected."""
from __future__ import annotations

from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-price-lists-unknown-service-code-rejected"
GROUP = "price-list-files"
SERVICES = ["pricing"]

# The Price List Query API has endpoints only in a few Regions; us-east-1 is one of them.
_PRICE_LIST_REGION = "us-east-1"
_NO_SUCH_SERVICE = "NoSuchPricedServiceQ7"


def _refusal(call):
    """The (code, message) a refused call raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"ServiceCode={_NO_SUCH_SERVICE!r} was accepted: {str(answer)[:300]}")


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListPriceLists for a ServiceCode no service has is refused with ResourceNotFoundException,
    unlike DescribeServices, which answers that code with no services; a real code lists files.

    Reference: https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_pricing_ListPriceLists.html
    """
    pricing = ctx.client("pricing", region=_PRICE_LIST_REGION)
    when = datetime.now(timezone.utc)

    listed = pricing.describe_services(ServiceCode=_NO_SUCH_SERVICE)["Services"]
    assert listed == [], f"DescribeServices knows {_NO_SUCH_SERVICE!r}: {listed!r}"

    got = _refusal(
        lambda: pricing.list_price_lists(
            ServiceCode=_NO_SUCH_SERVICE, EffectiveDate=when, CurrencyCode="USD",
            RegionCode="us-east-1",
        )
    )
    assert got == ("ResourceNotFoundException", "The specified service does not exist."), (
        f"ServiceCode={_NO_SUCH_SERVICE!r} answered {got!r}"
    )

    control = pricing.list_price_lists(
        ServiceCode="AmazonEC2", EffectiveDate=when, CurrencyCode="USD", RegionCode="us-east-1",
    )["PriceLists"]
    assert control, "AmazonEC2 in us-east-1 listed no price list"
    regions = {pl["RegionCode"] for pl in control}
    assert regions == {"us-east-1"}, f"AmazonEC2 us-east-1 entries name Regions {sorted(regions)!r}"
    assert all(pl["FileFormats"] for pl in control), "a listed price list has no file format"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
