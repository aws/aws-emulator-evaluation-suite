"""describe-offering-unlisted-arn-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-offering-unlisted-arn-rejected"
GROUP = "reference-data"
SERVICES = ["mediaconnect"]


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeOffering answers a listed offering's ARN, and the same ARN with an offering id
    the Region does not list is NotFoundException, so only listed offerings can be read.

    Reference: https://docs.aws.amazon.com/mediaconnect/latest/api/API_DescribeOffering.html
    """
    mc = ctx.client("mediaconnect")

    listed = mc.list_offerings(MaxResults=1000)["Offerings"]
    assert listed, f"ListOfferings returned no offerings in {ctx.region}"
    arns = {o["OfferingArn"] for o in listed}
    control = sorted(arns)[0]
    prefix, _, offering_id = control.rpartition(":")
    assert offering_id.isdigit(), f"offering ARN {control!r} does not end in a numeric offering id"

    got = mc.describe_offering(OfferingArn=control)["Offering"]
    assert got["OfferingArn"] == control, f"DescribeOffering of a listed ARN returned {got['OfferingArn']!r}"

    unlisted_id = int(offering_id) + 1
    while f"{prefix}:{unlisted_id}" in arns:
        unlisted_id += 1
    unlisted = f"{prefix}:{unlisted_id}"

    refused = _refusal(lambda: mc.describe_offering(OfferingArn=unlisted))
    assert refused == ("NotFoundException", "Not found: Offering not found"), (
        f"DescribeOffering of an unlisted offering id gave {refused!r}"
    )

    again = {o["OfferingArn"] for o in mc.list_offerings(MaxResults=1000)["Offerings"]}
    assert unlisted not in again, "the refused offering ARN appeared in ListOfferings"
    assert control in again, "the listed offering disappeared from ListOfferings"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
