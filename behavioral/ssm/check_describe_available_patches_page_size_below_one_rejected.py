"""describe-available-patches-page-size-below-one-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'describe-available-patches-page-size-below-one-rejected'
GROUP = 'patch-catalog-paging'
SERVICES = ['ssm']

_PRODUCT = [{"Key": "PRODUCT", "Values": ["WindowsServer2019"]}]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call answered {result!r}")


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A patch listing page holds as many patches as MaxResults asks for and pages onward,
    while a MaxResults of 0 is refused with a validation error naming the bound of 1.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DescribeAvailablePatches.html
    """
    ssm = ctx.client("ssm", config=Config(parameter_validation=False))

    full = ssm.describe_available_patches(Filters=_PRODUCT, MaxResults=100)
    ids = [p["Id"] for p in full["Patches"]]
    assert len(ids) == 100, f"a MaxResults of 100 returned {len(ids)} patches, expected 100"
    assert len(set(ids)) == 100, f"a page of 100 repeated patch ids: {len(set(ids))} distinct"
    assert full.get("NextToken"), "a full page of 100 carried no NextToken to the rest"

    over = ssm.describe_available_patches(Filters=_PRODUCT, MaxResults=101)
    assert len(over["Patches"]) == 101, (
        f"a MaxResults of 101 returned {len(over['Patches'])} patches, expected 101"
    )

    first = ssm.describe_available_patches(Filters=_PRODUCT, MaxResults=1)
    assert len(first["Patches"]) == 1, f"a MaxResults of 1 returned {len(first['Patches'])} patches"
    token = first.get("NextToken")
    assert token, "a page of 1 from a larger listing carried no NextToken"
    second = ssm.describe_available_patches(Filters=_PRODUCT, MaxResults=1, NextToken=token)
    assert len(second["Patches"]) == 1, f"the next page of 1 held {len(second['Patches'])} patches"
    assert second["Patches"][0]["Id"] != first["Patches"][0]["Id"], (
        f"the next page repeated patch {first['Patches'][0]['Id']!r} instead of advancing"
    )

    got = _refusal(lambda: ssm.describe_available_patches(Filters=_PRODUCT, MaxResults=0))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '0' at 'maxResults' failed to satisfy constraint: "
        "Member must have value greater than or equal to 1",
    ), f"a MaxResults of 0 was refused with {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
