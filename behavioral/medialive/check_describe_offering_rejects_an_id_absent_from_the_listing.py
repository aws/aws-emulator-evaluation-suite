"""describe-offering-rejects-an-id-absent-from-the-listing."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-offering-rejects-an-id-absent-from-the-listing"
GROUP = "offerings"
SERVICES = ["medialive"]


def _refusal(fn):
    """(code, message, HTTP status) of the refusal ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected DescribeOffering to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeOffering of a numeric id no offering in the Region carries is refused as not
    found, while the id of a listed offering beside it describes.
    """
    ml = ctx.client("medialive")
    listed = {
        o["OfferingId"] for page in ml.get_paginator("list_offerings").paginate()
        for o in page["Offerings"]
    }
    assert listed, "ListOfferings returned no offerings"

    control = min(listed)
    got = ml.describe_offering(OfferingId=control)
    assert got["OfferingId"] == control, f"describing {control} returned {got.get('OfferingId')!r}"

    unknown = "9" * 9
    while unknown in listed:
        unknown = str(int(unknown) - 1)
    code, message, status = _refusal(lambda: ml.describe_offering(OfferingId=unknown))
    assert (code, status) == ("NotFoundException", 404), (
        f"unknown offering {unknown} refused with {code!r} ({status}): {message!r}"
    )
    message = message or ""
    head, tail = "Offering ", " not found"
    assert message.startswith(head) and message.endswith(tail), (
        f"the refusal message {message!r} does not read 'Offering <id> not found'"
    )
    assert message[len(head):-len(tail)] == unknown, f"the refusal message {message!r} names another id"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
