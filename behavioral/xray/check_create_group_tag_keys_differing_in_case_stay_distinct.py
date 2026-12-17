"""create-group-tag-keys-differing-in-case-stay-distinct."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-group-tag-keys-differing-in-case-stay-distinct"
GROUP = "tagging"
SERVICES = ["xray"]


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
        for t in page.get("Tags", []):
            assert t["Key"] not in found, f"tag key {t['Key']!r} listed twice"
            found[t["Key"]] = t["Value"]
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tag keys on a group are case sensitive: CreateGroup keeps Stage and stage as two tags with
    their own values, and untagging one spelling removes only that key.

    Reference: https://docs.aws.amazon.com/xray/latest/devguide/xray-tagging.html
    """
    xray = ctx.client("xray")
    name = ctx.unique_name("sim2real-tagcase-")
    group = xray.create_group(
        GroupName=name,
        FilterExpression='service("sim2real-tagcase")',
        Tags=[
            {"Key": "sim2real", "Value": CHECK},
            {"Key": "Stage", "Value": "Prod"},
            {"Key": "stage", "Value": "prod"},
            {"Key": "STAGE", "Value": "PROD"},
        ],
    )["Group"]
    arn = group["GroupARN"]
    ctx.on_cleanup(lambda a=arn: _drop_group(xray, a))

    created = _tag_map(xray, arn)
    want = {"sim2real": CHECK, "Stage": "Prod", "stage": "prod", "STAGE": "PROD"}
    assert created == want, f"group tags were {created!r}, expected {want!r}"

    xray.untag_resource(ResourceARN=arn, TagKeys=["stage"])
    after = _tag_map(xray, arn)
    want.pop("stage")
    assert after == want, f"after untagging 'stage' the tags were {after!r}, expected {want!r}"

    # A retag of one spelling overwrites that key alone.
    xray.tag_resource(ResourceARN=arn, Tags=[{"Key": "STAGE", "Value": "Dev"}])
    retagged = _tag_map(xray, arn)
    want["STAGE"] = "Dev"
    assert retagged == want, f"after retagging 'STAGE' the tags were {retagged!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
