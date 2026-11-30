"""cfn-s3-cors-rule-id-over-255-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-s3-cors-rule-id-over-255-characters-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_STOPPED = ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED")
_ORIGIN = "https://app.example.com"
_ID_PATH = "/Resources/Site/Properties/CorsConfiguration/CorsRules/0/Id"
_ID_REASON = "#/CorsConfiguration/CorsRules/0/Id: expected maxLength: 255, actual: 256"


def _rule_id(length: int) -> str:
    """A deterministic rule id of exactly ``length`` characters."""
    return ("cors-rule-" * 30)[:length]


def _site(bucket: str, rule_id: str) -> str:
    rule = {"Id": rule_id, "AllowedMethods": ["GET", "HEAD"], "AllowedOrigins": [_ORIGIN]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Site": {
                "Type": "AWS::S3::Bucket",
                "Properties": {"BucketName": bucket,
                               "CorsConfiguration": {"CorsRules": [rule]}},
            },
        },
    })


def _until_stopped(cfn, stack: str, wait_s: float = 240.0) -> str:
    cutoff = time.monotonic() + wait_s
    while True:
        now = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if now in _STOPPED:
            return now
        if time.monotonic() > cutoff:
            raise AssertionError(f"stack remained {now!r} past {wait_s}s")
        time.sleep(3)


def _delete(cfn, stack: str) -> None:
    try:
        cfn.delete_stack(StackName=stack)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 180})


def _invalid(cfn, stack: str) -> list:
    """(logical id, path, reason) of each template validation error on the stack."""
    acc, req = [], {"StackName": stack}
    while True:
        page = cfn.describe_events(**req)
        acc.extend((e.get("LogicalResourceId"), e.get("ValidationPath"), e.get("ValidationStatusReason"))
                   for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR")
        nxt = page.get("NextToken")
        if not nxt:
            return acc
        req["NextToken"] = nxt


def _err(fn) -> tuple:
    try:
        r = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected an error but got {r!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CORS rule Id may be 255 characters, which S3 then serves back as the rule's ID, and a
    256-character Id stops the stack before the bucket is created.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    labels = [{"Key": "sim2real", "Value": CHECK}]
    longest = _rule_id(255)

    fit_bucket = ctx.unique_name("sim2real-xsvc-corsid-a-")
    fit_stack = ctx.unique_name("sim2real-xsvc-corsid-a-")
    cfn.create_stack(StackName=fit_stack, TemplateBody=_site(fit_bucket, longest), Tags=labels)
    ctx.on_cleanup(lambda: _delete(cfn, fit_stack))
    now = _until_stopped(cfn, fit_stack)
    assert now == "CREATE_COMPLETE", f"255-character Id stack settled as {now!r}"
    served = [(r.get("ID"), sorted(r["AllowedMethods"]), r["AllowedOrigins"])
              for r in s3.get_bucket_cors(Bucket=fit_bucket)["CORSRules"]]
    assert served == [(longest, ["GET", "HEAD"], [_ORIGIN])], (
        f"S3 CORS rules read back as {served!r}; expected the 255-character id with GET and HEAD"
    )

    over_bucket = ctx.unique_name("sim2real-xsvc-corsid-b-")
    over_stack = ctx.unique_name("sim2real-xsvc-corsid-b-")
    cfn.create_stack(StackName=over_stack, TemplateBody=_site(over_bucket, _rule_id(256)),
                     Tags=labels)
    ctx.on_cleanup(lambda: _delete(cfn, over_stack))
    now = _until_stopped(cfn, over_stack)
    assert now == "ROLLBACK_COMPLETE", f"256-character Id stack settled as {now!r}"
    bad = _invalid(cfn, over_stack)
    assert bad == [("Site", _ID_PATH, _ID_REASON)], (
        f"expected one validation error ('Site', {_ID_PATH!r}, {_ID_REASON!r}), got {bad!r}"
    )
    held = [r["LogicalResourceId"]
            for r in cfn.list_stack_resources(StackName=over_stack)["StackResourceSummaries"]]
    assert held == [], f"the refused stack lists resources {held!r}"
    got = _err(lambda: s3.head_bucket(Bucket=over_bucket))
    assert got == ("404", "Not Found"), f"HeadBucket for the refused bucket answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
