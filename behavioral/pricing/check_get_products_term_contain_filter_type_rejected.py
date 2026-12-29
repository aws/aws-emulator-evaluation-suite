"""get-products-term-contain-filter-type-rejected."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-products-term-contain-filter-type-rejected"
GROUP = "price-lookup"
SERVICES = ["pricing"]

# The Price List Query API answers only in a few endpoint Regions; us-east-1 is one of them.
_API_REGION = "us-east-1"


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError call() raises; a successful call is itself a failure."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but was answered: {answer!r}")


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetProducts takes only the five documented filter types: TERM_CONTAIN is refused with
    InvalidParameterException, while CONTAINS on the same field and value finds the product.

    Reference: https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_pricing_Filter.html
    """
    pricing = ctx.client("pricing", region=_API_REGION)

    def lookup(filter_type: str):
        return pricing.get_products(
            ServiceCode="AmazonEC2",
            Filters=[{"Type": filter_type, "Field": "instanceType", "Value": "t3.micro"}],
            MaxResults=1,
        )

    found = lookup("CONTAINS")["PriceList"]
    assert len(found) == 1, f"CONTAINS t3.micro with MaxResults=1 returned {len(found)} products"
    attrs = json.loads(found[0])["product"]["attributes"]
    assert "t3.micro" in attrs["instanceType"], (
        f"CONTAINS t3.micro answered instanceType {attrs['instanceType']!r}"
    )

    got = _refusal(lambda: lookup("TERM_CONTAIN"))
    want = (
        "InvalidParameterException",
        "Input Parameters are invalid. Filter Type should be: "
        "[TERM_MATCH, EQUALS, CONTAINS, ANY_OF, NONE_OF]",
    )
    assert got == want, f"Type='TERM_CONTAIN' was answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
