"""get-attribute-values-empty-attribute-name-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-attribute-values-empty-attribute-name-rejected"
GROUP = "attribute-discovery"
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


def _all_values(pricing, attribute: str) -> list[str]:
    """Every value of one AmazonEC2 attribute, following NextToken to the end."""
    values: list[str] = []
    kwargs = {"ServiceCode": "AmazonEC2", "AttributeName": attribute, "MaxResults": 100}
    while True:
        page = pricing.get_attribute_values(**kwargs)
        values.extend(v["Value"] for v in page["AttributeValues"])
        if not page.get("NextToken"):
            return values
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetAttributeValues refuses an empty AttributeName with InvalidParameterException rather
    than answering an empty list, while a named attribute of the same service lists its values.
    """
    pricing = ctx.client("pricing", region=_API_REGION)

    systems = _all_values(pricing, "operatingSystem")
    assert "Linux" in systems and "Windows" in systems, (
        f"operatingSystem values lack Linux or Windows: {systems!r}"
    )

    got = _refusal(
        lambda: pricing.get_attribute_values(ServiceCode="AmazonEC2", AttributeName="")
    )
    want = (
        "InvalidParameterException",
        "Input Parameters are invalid. attributeName cannot be null or empty",
    )
    assert got == want, f"AttributeName='' was answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
