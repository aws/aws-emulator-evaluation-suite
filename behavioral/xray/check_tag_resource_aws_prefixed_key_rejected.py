"""tag-resource-aws-prefixed-key-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-aws-prefixed-key-rejected"
GROUP = "tagging"
SERVICES = ["xray"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _drop_group(xray, arn):
    try:
        xray.delete_group(GroupARN=arn)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "InvalidRequestException":
            raise


def _tag_map(xray, arn):
    found = {}
    token = None
    while True:
        extra = {"NextToken": token} if token else {}
        page = xray.list_tags_for_resource(ResourceARN=arn, **extra)
        found.update({t["Key"]: t["Value"] for t in page.get("Tags", [])})
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResource refuses a tag key in the reserved aws: namespace and applies nothing from that
    request, not even its valid tag, while a key that merely starts with "aws" is accepted.

    Reference: https://docs.aws.amazon.com/xray/latest/devguide/xray-tagging.html
    """
    xray = ctx.client("xray")
    name = ctx.unique_name("sim2real-tagns-")
    group = xray.create_group(
        GroupName=name,
        FilterExpression='service("sim2real-tagns")',
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Group"]
    arn = group["GroupARN"]
    ctx.on_cleanup(lambda a=arn: _drop_group(xray, a))

    # Legal neighbour: "awsx:" is outside the reserved namespace.
    xray.tag_resource(ResourceARN=arn, Tags=[{"Key": "awsx:owner", "Value": "platform"}])
    before = _tag_map(xray, arn)
    assert before.get("awsx:owner") == "platform", f"neighbour key not applied; tags are {before!r}"

    code, message = _refusal(
        lambda: xray.tag_resource(
            ResourceARN=arn,
            Tags=[
                {"Key": "cost-centre", "Value": "4711"},
                {"Key": "aws:owner", "Value": "platform"},
            ],
        )
    )
    assert (code, message) == (
        "InvalidRequestException",
        "Caller is an end user and not allowed to mutate system tags",
    ), (
        f"reserved-prefix tag answered {code!r}: {message!r}"
    )

    after = _tag_map(xray, arn)
    assert "aws:owner" not in after, f"the reserved key was stored anyway: {after!r}"
    assert "cost-centre" not in after, (
        f"the valid tag from the refused request was applied: {after!r}"
    )
    assert after == before, f"a refused TagResource changed the tags from {before!r} to {after!r}"

    # The same valid tag, sent alone, is accepted.
    xray.tag_resource(ResourceARN=arn, Tags=[{"Key": "cost-centre", "Value": "4711"}])
    final = _tag_map(xray, arn)
    assert final.get("cost-centre") == "4711", f"valid tag not applied on its own: {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
