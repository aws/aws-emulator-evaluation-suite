"""cfn-s3-versioning-status-outside-its-two-values-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-s3-versioning-status-outside-its-two-values-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
})
_BAD_PATH = "/Resources/Store/Properties/VersioningConfiguration/Status"
_BAD_REASON = "Disabled is not a valid enum value. Supported values: [Enabled, Suspended]"


def _bucket_template(name: str, status: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Store": {
                "Type": "AWS::S3::Bucket",
                "Properties": {
                    "BucketName": name,
                    "VersioningConfiguration": {"Status": status},
                },
            },
        },
    })


def _settle(cfn, stack: str, limit_s: float = 240.0) -> str:
    """Status of ``stack`` once it stops moving; raises if it is still moving at ``limit_s``."""
    stop = time.monotonic() + limit_s
    while True:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {status!r} after {limit_s}s")
        time.sleep(3)


def _remove_stack(cfn, stack: str) -> None:
    try:
        cfn.delete_stack(StackName=stack)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 180})


def _template_errors(cfn, stack: str) -> list:
    """Every VALIDATION_ERROR operation event of ``stack`` as (logical id, path, reason)."""
    found, token = [], None
    while True:
        page = cfn.describe_events(StackName=stack, **({"NextToken": token} if token else {}))
        for ev in page["OperationEvents"]:
            if ev.get("EventType") == "VALIDATION_ERROR":
                found.append((ev.get("LogicalResourceId"), ev.get("ValidationPath"),
                              ev.get("ValidationStatusReason")))
        token = page.get("NextToken")
        if not token:
            return found


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to fail but returned {got!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A bucket's VersioningConfiguration Status takes only Enabled or Suspended: Suspended deploys
    and S3 reports the bucket Suspended, while Disabled stops the stack before any bucket exists.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    kept_bucket = ctx.unique_name("sim2real-xsvc-vstat-a-")
    kept_stack = ctx.unique_name("sim2real-xsvc-vstat-a-")
    cfn.create_stack(StackName=kept_stack, TemplateBody=_bucket_template(kept_bucket, "Suspended"),
                     Tags=labels)
    ctx.on_cleanup(lambda: _remove_stack(cfn, kept_stack))
    status = _settle(cfn, kept_stack)
    assert status == "CREATE_COMPLETE", f"Suspended stack settled as {status!r}, not CREATE_COMPLETE"
    state = s3.get_bucket_versioning(Bucket=kept_bucket).get("Status")
    assert state == "Suspended", f"S3 reports versioning {state!r} for the Suspended bucket"

    refused_bucket = ctx.unique_name("sim2real-xsvc-vstat-b-")
    refused_stack = ctx.unique_name("sim2real-xsvc-vstat-b-")
    cfn.create_stack(StackName=refused_stack,
                     TemplateBody=_bucket_template(refused_bucket, "Disabled"), Tags=labels)
    ctx.on_cleanup(lambda: _remove_stack(cfn, refused_stack))
    status = _settle(cfn, refused_stack)
    assert status == "ROLLBACK_COMPLETE", f"Disabled stack settled as {status!r}, not ROLLBACK_COMPLETE"
    errors = _template_errors(cfn, refused_stack)
    assert errors == [("Store", _BAD_PATH, _BAD_REASON)], (
        f"expected one validation error ('Store', {_BAD_PATH!r}, {_BAD_REASON!r}), got {errors!r}"
    )
    held = [r["LogicalResourceId"]
            for r in cfn.list_stack_resources(StackName=refused_stack)["StackResourceSummaries"]]
    assert held == [], f"the refused stack still lists resources {held!r}"
    got = _refusal(lambda: s3.head_bucket(Bucket=refused_bucket))
    assert got == ("404", "Not Found"), f"HeadBucket on the refused bucket answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
