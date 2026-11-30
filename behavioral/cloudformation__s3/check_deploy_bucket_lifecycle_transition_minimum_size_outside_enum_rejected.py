"""deploy-bucket-lifecycle-transition-minimum-size-outside-enum-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-bucket-lifecycle-transition-minimum-size-outside-enum-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_SETTLED = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"}
_FIELD_PATH = "/Resources/Archive/Properties/LifecycleConfiguration/TransitionDefaultMinimumObjectSize"
_HEAD_MISSING = ("404", "Not Found")


def _stack_body(bucket: str, min_size: str) -> str:
    rule = {
        "Id": "abort-stale-uploads",
        "Status": "Enabled",
        "Prefix": "staging/",
        "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 7},
    }
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Archive": {
                    "Type": "AWS::S3::Bucket",
                    "Properties": {
                        "BucketName": bucket,
                        "LifecycleConfiguration": {
                            "Rules": [rule],
                            "TransitionDefaultMinimumObjectSize": min_size,
                        },
                    },
                }
            },
        }
    )


def _settle(cfn, stack: str) -> str:
    """Poll until the stack leaves its in-progress states; return the final status."""
    give_up = time.monotonic() + 420
    status = None
    while time.monotonic() < give_up:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        time.sleep(2)
    raise AssertionError(f"stack never settled; last status {status!r}")


def _validation_paths(cfn, stack: str) -> list[tuple]:
    """(logical id, path) of each VALIDATION_ERROR operation event, with the reasons for messages."""
    hits: list[tuple] = []
    args = {"StackName": stack}
    while True:
        resp = cfn.describe_events(**args)
        hits.extend(
            (ev.get("LogicalResourceId"), ev.get("ValidationPath"), ev.get("ValidationStatusReason"))
            for ev in resp["OperationEvents"]
            if ev.get("EventType") == "VALIDATION_ERROR"
        )
        if not resp.get("NextToken"):
            return hits
        args["NextToken"] = resp["NextToken"]


def _remove_stack(cfn, stack: str) -> None:
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError raised by fn; success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"call was expected to be refused but returned {out!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:deploy",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """TransitionDefaultMinimumObjectSize takes only its two documented values: a 64K variant fails
    template validation and creates no bucket, while all_storage_classes_128K deploys and S3
    reports it on the bucket's lifecycle configuration.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    ok_bucket = ctx.unique_name("sim2real-xsvc-lcmin-")
    ok_stack = ctx.unique_name("sim2real-xsvc-lcmin-ok-")
    cfn.create_stack(
        StackName=ok_stack, TemplateBody=_stack_body(ok_bucket, "all_storage_classes_128K"), Tags=labels
    )
    ctx.on_cleanup(lambda: _remove_stack(cfn, ok_stack))
    status = _settle(cfn, ok_stack)
    assert status == "CREATE_COMPLETE", f"128K stack: expected CREATE_COMPLETE, got {status!r}"
    lc = s3.get_bucket_lifecycle_configuration(Bucket=ok_bucket)
    assert lc.get("TransitionDefaultMinimumObjectSize") == "all_storage_classes_128K", (
        f"bucket lifecycle minimum size: expected 'all_storage_classes_128K', "
        f"got {lc.get('TransitionDefaultMinimumObjectSize')!r}"
    )
    ids = [r.get("ID") for r in lc.get("Rules", [])]
    assert ids == ["abort-stale-uploads"], f"bucket lifecycle rule ids: got {ids!r}"

    bad_bucket = ctx.unique_name("sim2real-xsvc-lcmin-")
    bad_stack = ctx.unique_name("sim2real-xsvc-lcmin-bad-")
    cfn.create_stack(
        StackName=bad_stack, TemplateBody=_stack_body(bad_bucket, "all_storage_classes_64K"), Tags=labels
    )
    ctx.on_cleanup(lambda: _remove_stack(cfn, bad_stack))
    status = _settle(cfn, bad_stack)
    assert status == "ROLLBACK_COMPLETE", f"64K stack: expected ROLLBACK_COMPLETE, got {status!r}"
    found = _validation_paths(cfn, bad_stack)
    located = [(lid, path) for lid, path, _ in found]
    assert located == [("Archive", _FIELD_PATH)], (
        f"64K stack: expected one validation error at {_FIELD_PATH!r}, got {found!r}"
    )
    left = [r["LogicalResourceId"] for r in cfn.list_stack_resources(StackName=bad_stack)["StackResourceSummaries"]]
    assert left == [], f"64K stack: no resource should have been provisioned, got {left!r}"
    got = _refusal(lambda: s3.head_bucket(Bucket=bad_bucket))
    assert got == _HEAD_MISSING, f"64K stack's bucket must not exist {_HEAD_MISSING!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
