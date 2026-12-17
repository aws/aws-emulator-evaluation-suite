"""untag-group-reserved-aws-key-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-group-reserved-aws-key-rejected"
GROUP = "tagging"
SERVICES = ["xray"]


def _tags_of(xr, arn: str) -> dict:
    found = {}
    for page in xr.get_paginator("list_tags_for_resource").paginate(ResourceARN=arn):
        for t in page["Tags"]:
            found[t["Key"]] = t["Value"]
    return found


def _refusal(fn) -> tuple:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource on a group refuses a key list naming an aws: key and removes nothing, so the
    list's other key stays until it is removed on its own.

    Reference: https://docs.aws.amazon.com/xray/latest/api/API_UntagResource.html
    """
    xr = ctx.client("xray")
    name = ctx.unique_name("sim2real-xu-")
    group = xr.create_group(
        GroupName=name, FilterExpression='service("inventory")',
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "stage", "Value": "beta"}],
    )["Group"]
    ctx.on_cleanup(lambda: xr.delete_group(GroupName=name))
    arn = group["GroupARN"]

    refused = _refusal(lambda: xr.untag_resource(ResourceARN=arn, TagKeys=["stage", "aws:stage"]))
    assert refused == (
        "InvalidRequestException", "Caller is an end user and not allowed to mutate system tags"
    ), f"a key list naming an aws: key must be refused with its reason, got {refused!r}"

    held = _tags_of(xr, arn)
    assert held == {"sim2real": CHECK, "stage": "beta"}, (
        f"the refused untag must remove nothing, the group carries {held!r}"
    )

    xr.untag_resource(ResourceARN=arn, TagKeys=["stage"])
    held = _tags_of(xr, arn)
    assert held == {"sim2real": CHECK}, (
        f"the legal key removed alone must be gone, the group carries {held!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
