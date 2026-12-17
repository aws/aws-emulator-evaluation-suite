"""tag-keys-differing-only-in-case-are-distinct."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-keys-differing-only-in-case-are-distinct"
GROUP = "tagging"
SERVICES = ["xray"]


def _delete_group(xray, name: str) -> None:
    try:
        xray.delete_group(GroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidRequestException":
            raise


def _tags_of(xray, arn: str) -> dict:
    found = {}
    for page in xray.get_paginator("list_tags_for_resource").paginate(ResourceARN=arn):
        found.update({t["Key"]: t["Value"] for t in page["Tags"]})
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource treats keys and values as case sensitive: 'Stage', 'stage' and 'STAGE' are three
    tags, overwriting one leaves the others, and untagging 'stage' removes only that key.

    Reference: https://docs.aws.amazon.com/xray/latest/devguide/xray-tagging.html
    """
    xray = ctx.client("xray")
    name = ctx.unique_name("sim2real-tcase-")
    arn = xray.create_group(GroupName=name, FilterExpression=f'service("{name}")')["Group"][
        "GroupARN"
    ]
    ctx.on_cleanup(lambda n=name: _delete_group(xray, n))

    xray.tag_resource(
        ResourceARN=arn,
        Tags=[
            {"Key": "Stage", "Value": "Prod"},
            {"Key": "stage", "Value": "prod"},
            {"Key": "STAGE", "Value": "PROD"},
        ],
    )
    first = _tags_of(xray, arn)
    assert first == {"Stage": "Prod", "stage": "prod", "STAGE": "PROD"}, (
        f"three keys differing only in case must be three tags with their own values; got {first!r}"
    )

    xray.tag_resource(ResourceARN=arn, Tags=[{"Key": "Stage", "Value": "beta"}])
    second = _tags_of(xray, arn)
    assert second == {"Stage": "beta", "stage": "prod", "STAGE": "PROD"}, (
        f"re-tagging 'Stage' must overwrite only that key; got {second!r}"
    )

    xray.untag_resource(ResourceARN=arn, TagKeys=["stage"])
    third = _tags_of(xray, arn)
    assert third == {"Stage": "beta", "STAGE": "PROD"}, (
        f"untagging 'stage' must remove only the lower-case key; got {third!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
