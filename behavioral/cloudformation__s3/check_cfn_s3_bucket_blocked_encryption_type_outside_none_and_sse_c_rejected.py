"""cfn-s3-bucket-blocked-encryption-type-outside-none-and-sse-c-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-s3-bucket-blocked-encryption-type-outside-none-and-sse-c-rejected"
GROUP = "cloudformation"
SERVICES = ["cloudformation", "s3"]


def _template(bucket: str, blocked: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Crate": {
                "Type": "AWS::S3::Bucket",
                "Properties": {
                    "BucketName": bucket,
                    "BucketEncryption": {"ServerSideEncryptionConfiguration": [{
                        "ServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
                        "BlockedEncryptionTypes": {"EncryptionType": [blocked]},
                    }]},
                },
            },
        },
    })


def _settle(cf, stack_id: str, goal: str, budget_s: float = 600.0) -> None:
    """Block until the stack has no *_IN_PROGRESS status, then demand ``goal``."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            assert status == goal, f"stack stopped at {status!r}, expected {goal!r}"
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s}s")
        time.sleep(3)


def _remove_stack(cf, stack_id: str) -> None:
    cf.delete_stack(StackName=stack_id)
    _settle(cf, stack_id, "DELETE_COMPLETE")


def _blocked(s3, bucket: str) -> list:
    rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    assert len(rules) == 1, f"expected a single encryption rule, got {len(rules)}"
    return rules[0]["BlockedEncryptionTypes"]["EncryptionType"]


def _crate_statuses(cf, stack_id: str) -> list[str]:
    out = []
    for page in cf.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        out += [e["ResourceStatus"] for e in page["StackEvents"]
                if e["LogicalResourceId"] == "Crate"]
    return out


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AWS::S3::Bucket BlockedEncryptionTypes takes only NONE or SSE-C: an update naming SSE-KMS
    rolls back before reaching the bucket, SSE-C stays blocked, and the neighbour NONE applies.
    """
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-xsvc-blkenc")
    bucket = ctx.unique_name("sim2real-xsvc-blkenc-b")

    stack_id = cf.create_stack(
        StackName=stack, TemplateBody=_template(bucket, "SSE-C"),
        Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cf, sid))
    _settle(cf, stack_id, "CREATE_COMPLETE")
    assert _blocked(s3, bucket) == ["SSE-C"], f"after create: {_blocked(s3, bucket)!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(bucket, "SSE-KMS"))
    _settle(cf, stack_id, "UPDATE_ROLLBACK_COMPLETE")
    statuses = _crate_statuses(cf, stack_id)
    # The out-of-enum value is refused before the bucket resource is touched at all.
    touched = [st for st in statuses if st.startswith("UPDATE_")]
    assert touched == [], f"the refused update reached the bucket resource: {touched!r}"
    held = _blocked(s3, bucket)
    assert held == ["SSE-C"], f"after the refused update the bucket blocks {held!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(bucket, "NONE"))
    _settle(cf, stack_id, "UPDATE_COMPLETE")
    final = _blocked(s3, bucket)
    assert final == ["NONE"], f"after the legal update the bucket blocks {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
