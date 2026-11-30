"""deploy-cfn-bucket-tagging-that-drops-system-tags-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-bucket-tagging-that-drops-system-tags-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_LOGICAL = "RetagBucket"


def _remove_stack(cfn, stack: str) -> None:
    """Delete the stack and wait until it is gone; a failed delete raises."""
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _tag_map(s3, bucket: str) -> dict:
    return {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=bucket)["TagSet"]}


def _poll_tags(s3, bucket: str, want, budget_s: float = 60.0) -> dict:
    """Bucket tags once ``want(tags)`` holds; raises with the last read when it never does."""
    deadline = time.monotonic() + budget_s
    seen: dict = {}
    while time.monotonic() < deadline:
        seen = _tag_map(s3, bucket)
        if want(seen):
            return seen
        time.sleep(2)
    raise AssertionError(f"bucket tags never reached the expected set; keys {sorted(seen)!r}")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On a stack-created bucket, a PutBucketTagging set that leaves out the CloudFormation system
    tags is refused and changes nothing; the same set carrying them unchanged replaces the tags.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-xsvc-retag-")
    bucket = ctx.unique_name("sim2real-xsvc-retag-").lower()

    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            _LOGICAL: {
                "Type": "AWS::S3::Bucket",
                "Properties": {"BucketName": bucket,
                               "Tags": [{"Key": "sim2real", "Value": CHECK}]},
            }
        },
    }
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template))
    ctx.on_cleanup(lambda name=stack: _remove_stack(cfn, name))
    cfn.get_waiter("stack_create_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    before = _poll_tags(s3, bucket, lambda t: "aws:cloudformation:logical-id" in t)
    system = {k: v for k, v in before.items() if k.startswith("aws:cloudformation:")}
    assert sorted(system) == [
        "aws:cloudformation:logical-id", "aws:cloudformation:stack-id",
        "aws:cloudformation:stack-name",
    ], f"the stack's bucket carries system tag keys {sorted(system)!r}"

    user_set = [{"Key": "sim2real", "Value": CHECK}, {"Key": "cost-center", "Value": "4410"}]
    got = _refusal(lambda: s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": user_set}))
    assert got == ("InvalidTag", "System tags cannot be removed by requester"), (
        f"a tag set without the system tags answered {got!r}"
    )
    unchanged = _tag_map(s3, bucket)
    assert unchanged == before, (
        f"the refused call changed the tag keys from {sorted(before)!r} to {sorted(unchanged)!r}"
    )

    kept = user_set + [{"Key": k, "Value": v} for k, v in system.items()]
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": kept})
    expected = {t["Key"]: t["Value"] for t in kept}
    after = _poll_tags(s3, bucket, lambda t: "cost-center" in t)
    assert after == expected, (
        f"after the accepted call the tag keys are {sorted(after)!r}, expected {sorted(expected)!r}; "
        f"keys whose value differs {sorted(k for k in expected if after.get(k) != expected[k])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
