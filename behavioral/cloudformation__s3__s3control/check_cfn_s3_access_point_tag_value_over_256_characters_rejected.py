"""cfn-s3-access-point-tag-value-over-256-characters-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-s3-access-point-tag-value-over-256-characters-rejected"
GROUP = "cloudformation"
SERVICES = ["cloudformation", "s3control"]


def _template(bucket: str, point: str, label: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Hold": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": bucket}},
            "Tap": {
                "Type": "AWS::S3::AccessPoint",
                "Properties": {
                    "Bucket": {"Ref": "Hold"},
                    "Name": point,
                    "Tags": [{"Key": "label", "Value": label}],
                },
            },
        },
    })


def _settle(cf, stack_id: str, goal: str, budget_s: float = 600.0) -> None:
    """Wait for the stack to leave every *_IN_PROGRESS status, then require ``goal``."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            assert status == goal, f"stack came to rest at {status!r}, expected {goal!r}"
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s}s")
        time.sleep(3)


def _remove_stack(cf, stack_id: str) -> None:
    cf.delete_stack(StackName=stack_id)
    _settle(cf, stack_id, "DELETE_COMPLETE")


def _label(s3c, account: str, point: str) -> str:
    arn = s3c.get_access_point(AccountId=account, Name=point)["AccessPointArn"]
    found = [t["Value"] for t in
             s3c.list_tags_for_resource(AccountId=account, ResourceArn=arn)["Tags"]
             if t["Key"] == "label"]
    assert len(found) == 1, f"expected one 'label' tag, found {len(found)}"
    return found[0]


def _tap_statuses(cf, stack_id: str) -> list[str]:
    statuses = []
    for page in cf.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        statuses += [e["ResourceStatus"] for e in page["StackEvents"]
                     if e["LogicalResourceId"] == "Tap"]
    return statuses


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An access point tag value of 256 characters deploys, one of 257 fails the stack update,
    which rolls back leaving the stored tag untouched; a legal 256-character value then applies.
    """
    cf = ctx.client("cloudformation")
    s3c = ctx.client("s3control")
    stack = ctx.unique_name("sim2real-xsvc-aptag")
    bucket = ctx.unique_name("sim2real-xsvc-aptag-b")
    point = ctx.unique_name("sim2real-aptag")
    at_limit = "a" * 256
    over = "b" * 257
    restored = "c" * 256

    stack_id = cf.create_stack(
        StackName=stack, TemplateBody=_template(bucket, point, at_limit),
        Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cf, sid))
    _settle(cf, stack_id, "CREATE_COMPLETE")
    first = _label(s3c, ctx.account, point)
    assert first == at_limit, f"stored label is {len(first)} chars, expected the 256-char value"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(bucket, point, over))
    _settle(cf, stack_id, "UPDATE_ROLLBACK_COMPLETE")
    assert "UPDATE_FAILED" in _tap_statuses(cf, stack_id), (
        f"no UPDATE_FAILED event for the access point: {_tap_statuses(cf, stack_id)!r}"
    )
    kept = _label(s3c, ctx.account, point)
    assert kept == at_limit, f"after the refused update the label is {len(kept)} chars of {kept[:1]!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(bucket, point, restored))
    _settle(cf, stack_id, "UPDATE_COMPLETE")
    final = _label(s3c, ctx.account, point)
    assert final == restored, f"legal update left a {len(final)}-char label of {final[:1]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
