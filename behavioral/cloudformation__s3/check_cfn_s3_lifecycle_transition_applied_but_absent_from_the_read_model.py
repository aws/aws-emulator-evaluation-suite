"""cfn-s3-lifecycle-transition-applied-but-absent-from-the-read-model."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-s3-lifecycle-transition-applied-but-absent-from-the-read-model"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_ENDED = ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED")
_RULE = {"Id": "to-infrequent-access", "Status": "Enabled", "Prefix": "logs/",
         "Transition": {"StorageClass": "STANDARD_IA", "TransitionInDays": 45}}


def _archive(bucket: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Archive": {
                "Type": "AWS::S3::Bucket",
                "Properties": {"BucketName": bucket,
                               "LifecycleConfiguration": {"Rules": [_RULE]}},
            },
        },
    })


def _ended(cfn, stack: str, span_s: float = 240.0) -> str:
    limit = time.monotonic() + span_s
    while True:
        cur = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if cur in _ENDED:
            return cur
        if time.monotonic() > limit:
            raise AssertionError(f"stack held {cur!r} beyond {span_s}s")
        time.sleep(3)


def _discard(cfn, stack: str) -> None:
    try:
        cfn.delete_stack(StackName=stack)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 180})


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A lifecycle rule's singular Transition is write-only: S3 applies it as the rule's transition,
    and the resource CloudFormation reads back for drift carries no Transition member.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-wotr-")
    stack = ctx.unique_name("sim2real-xsvc-wotr-")

    cfn.create_stack(StackName=stack, TemplateBody=_archive(bucket),
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _discard(cfn, stack))
    cur = _ended(cfn, stack)
    assert cur == "CREATE_COMPLETE", f"stack settled as {cur!r}, not CREATE_COMPLETE"

    rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    applied = [(r.get("ID"), r.get("Status"), r.get("Transitions")) for r in rules]
    assert applied == [("to-infrequent-access", "Enabled",
                        [{"Days": 45, "StorageClass": "STANDARD_IA"}])], (
        f"S3 lifecycle rules read back as {applied!r}; expected one rule moving to STANDARD_IA at 45 days"
    )

    drift = cfn.detect_stack_resource_drift(StackName=stack, LogicalResourceId="Archive")
    drift = drift["StackResourceDrift"]
    read_rules = json.loads(drift["ActualProperties"])["LifecycleConfiguration"]["Rules"]
    want_rule = {"Id": "to-infrequent-access", "Prefix": "logs/", "Status": "Enabled"}
    assert read_rules == [want_rule], (
        f"the read model's lifecycle rules were {read_rules!r}, expected {[want_rule]!r} "
        f"with no Transition member"
    )
    kept_rules = json.loads(drift["ExpectedProperties"])["LifecycleConfiguration"]["Rules"]
    assert kept_rules == [want_rule], (
        f"the expected lifecycle rules were {kept_rules!r}, expected {[want_rule]!r} "
        f"with the write-only Transition left out"
    )
    state = drift["StackResourceDriftStatus"]
    diffs = drift.get("PropertyDifferences")
    assert (state, diffs) == ("IN_SYNC", []), (
        f"drift on the untouched bucket was {state!r} with differences {diffs!r}, expected IN_SYNC, []"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
