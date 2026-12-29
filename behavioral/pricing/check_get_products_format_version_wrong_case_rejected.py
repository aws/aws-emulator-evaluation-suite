"""get-products-format-version-wrong-case-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-products-format-version-wrong-case-rejected"
GROUP = "format-version"
SERVICES = ["pricing"]

# The Price List Query API has endpoints only in a few Regions; us-east-1 is one of them.
_PRICE_LIST_REGION = "us-east-1"
_ONE_SKU = [
    {"Type": "TERM_MATCH", "Field": "instanceType", "Value": "t3.micro"},
    {"Type": "TERM_MATCH", "Field": "regionCode", "Value": "us-east-1"},
    {"Type": "TERM_MATCH", "Field": "operatingSystem", "Value": "Linux"},
    {"Type": "TERM_MATCH", "Field": "tenancy", "Value": "Shared"},
    {"Type": "TERM_MATCH", "Field": "preInstalledSw", "Value": "NA"},
    {"Type": "TERM_MATCH", "Field": "capacitystatus", "Value": "Used"},
]


def _refusal(call):
    """The (code, message) a refused call raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"FormatVersion='AWS_V1' was accepted: {str(answer)[:300]}")


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetProducts matches FormatVersion case-sensitively: AWS_V1 is refused with
    InvalidParameterException, while aws_v1 and an omitted FormatVersion return the same product.

    Reference: https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_pricing_GetProducts.html
    """
    pricing = ctx.client("pricing", region=_PRICE_LIST_REGION)

    explicit = pricing.get_products(
        ServiceCode="AmazonEC2", Filters=_ONE_SKU, FormatVersion="aws_v1", MaxResults=10
    )
    assert explicit["FormatVersion"] == "aws_v1", f"echoed {explicit.get('FormatVersion')!r}"
    assert len(explicit["PriceList"]) == 1, (
        f"the filter set matched {len(explicit['PriceList'])} products, expected one"
    )

    got = _refusal(
        lambda: pricing.get_products(
            ServiceCode="AmazonEC2", Filters=_ONE_SKU, FormatVersion="AWS_V1", MaxResults=10
        )
    )
    assert got == (
        "InvalidParameterException",
        "Input Parameters are invalid. formatVersion should be aws_v1",
    ), f"FormatVersion='AWS_V1' answered {got!r}"

    defaulted = pricing.get_products(ServiceCode="AmazonEC2", Filters=_ONE_SKU, MaxResults=10)
    assert defaulted["FormatVersion"] == "aws_v1", (
        f"an omitted FormatVersion answered in {defaulted.get('FormatVersion')!r}"
    )
    assert defaulted["PriceList"] == explicit["PriceList"], (
        "an omitted FormatVersion returned a different product than FormatVersion='aws_v1'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
