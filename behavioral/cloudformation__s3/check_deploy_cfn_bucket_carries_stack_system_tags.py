"""deploy-cfn-bucket-carries-stack-system-tags."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-bucket-carries-stack-system-tags"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_LOGICAL = "LedgerBucket"


def _remove_stack(cfn, stack: str) -> None:
    """Delete the stack and wait until it is gone; a failed delete raises."""
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _bucket_tags(s3, bucket: str) -> dict:
    return {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=bucket)["TagSet"]}


def _tags_once_stamped(s3, bucket: str, budget_s: float = 60.0) -> dict:
    """Bucket tags once the stack-name system tag is readable; raises when it never is."""
    deadline = time.monotonic() + budget_s
    seen: dict = {}
    while time.monotonic() < deadline:
        seen = _bucket_tags(s3, bucket)
        if "aws:cloudformation:stack-name" in seen:
            return seen
        time.sleep(2)
    raise AssertionError(f"bucket tags never carried the stack-name system tag; keys {sorted(seen)!r}")


def _listed_until_gone(s3, bucket: str, budget_s: float = 120.0) -> list:
    """Names ListBuckets returns for ``bucket``'s prefix once it is absent; raises if it stays."""
    deadline = time.monotonic() + budget_s
    names: list = []
    while time.monotonic() < deadline:
        names = [b["Name"] for b in s3.list_buckets(Prefix=bucket).get("Buckets", [])]
        if bucket not in names:
            return names
        time.sleep(2)
    raise AssertionError(f"ListBuckets still listed the bucket {budget_s}s after its stack was deleted")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bucket a stack creates carries the stack-name, stack-id and logical-id system tags beside
    the template's own tag and the stack-level tag, and is gone once the stack is deleted.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-xsvc-systag-")
    bucket = ctx.unique_name("sim2real-xsvc-systag-").lower()

    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            _LOGICAL: {
                "Type": "AWS::S3::Bucket",
                "Properties": {
                    "BucketName": bucket,
                    "Tags": [{"Key": "ledger-owner", "Value": "Example Corp"}],
                },
            }
        },
    }
    created = cfn.create_stack(
        StackName=stack,
        TemplateBody=json.dumps(template),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=stack: _remove_stack(cfn, name))
    stack_id = created["StackId"]
    cfn.get_waiter("stack_create_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    physical = cfn.describe_stack_resource(StackName=stack, LogicalResourceId=_LOGICAL)[
        "StackResourceDetail"
    ]["PhysicalResourceId"]
    assert physical == bucket, f"the stack's bucket is {physical!r}, expected {bucket!r}"

    got = _tags_once_stamped(s3, bucket)
    expected = {
        "aws:cloudformation:stack-name": stack,
        "aws:cloudformation:stack-id": stack_id,
        "aws:cloudformation:logical-id": _LOGICAL,
        "ledger-owner": "Example Corp",
        "sim2real": CHECK,
    }
    assert got == expected, (
        f"bucket tag keys {sorted(got)!r}, expected {sorted(expected)!r}; "
        f"keys whose value differs {sorted(k for k in expected if got.get(k) != expected[k])!r}"
    )

    _remove_stack(cfn, stack)
    listed = _listed_until_gone(s3, bucket)
    assert bucket not in listed, f"the deleted stack's bucket is still listed among {len(listed)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
