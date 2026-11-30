"""cfn-s3-cors-rule-count-past-one-hundred-rejected-by-the-bucket."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-s3-cors-rule-count-past-one-hundred-rejected-by-the-bucket"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_LIMIT = 100
_TOO_MANY = "The number of CORS rules should not exceed allowed limit of 100 rules."
_DONE = frozenset({"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"})


def _origins(count: int) -> list[str]:
    return [f"https://tenant{n:03d}.example.org" for n in range(count)]


def _rules(count: int) -> list[dict]:
    return [{"AllowedMethods": ["GET"], "AllowedOrigins": [o]} for o in _origins(count)]


def _template(bucket: str, count: int) -> str:
    return json.dumps({
        "Resources": {
            "Media": {
                "Type": "AWS::S3::Bucket",
                "Properties": {"BucketName": bucket, "CorsConfiguration": {"CorsRules": _rules(count)}},
            },
        },
    })


def _await(cfn, stack: str, limit_s: float = 300.0) -> str:
    """Poll the stack until it leaves its in-progress states; raise at the limit."""
    stop = time.monotonic() + limit_s
    while True:
        state = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if state in _DONE:
            return state
        if time.monotonic() > stop:
            raise AssertionError(f"{stack} still {state!r} after {limit_s:.0f}s")
        time.sleep(3)


def _remove(cfn, stack: str) -> None:
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _resource_statuses(cfn, stack: str) -> list[str]:
    """Every ResourceStatus the stack's events record for the Media bucket, oldest first."""
    seen: list[str] = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack):
        seen.extend(e["ResourceStatus"] for e in page["StackEvents"] if e["LogicalResourceId"] == "Media")
    return list(reversed(seen))


def _schema_events(cfn, stack: str) -> list:
    out: list = []
    req = {"StackName": stack}
    while True:
        page = cfn.describe_events(**req)
        out.extend(e for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR")
        if not page.get("NextToken"):
            return out
        req["NextToken"] = page["NextToken"]


def _denied(fn) -> tuple:
    """(code, message) raised by ``fn``; a call that goes through fails the check."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to fail, but it returned {reply!r}")


@tags(
    "axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control",
)
def run(ctx) -> None:
    """A bucket template with 100 CORS rules deploys them all, while 101 pass the type's schema
    and are refused by S3 itself, so the stack rolls back and leaves no bucket behind.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    at_limit = ctx.unique_name("sim2real-xsvc-cors100-")
    at_limit_stack = ctx.unique_name("sim2real-xsvc-cors100-")
    cfn.create_stack(StackName=at_limit_stack, TemplateBody=_template(at_limit, _LIMIT), Tags=labels)
    ctx.on_cleanup(lambda: _remove(cfn, at_limit_stack))
    state = _await(cfn, at_limit_stack)
    assert state == "CREATE_COMPLETE", f"the {_LIMIT}-rule stack settled as {state!r}"
    stored = s3.get_bucket_cors(Bucket=at_limit)["CORSRules"]
    stored_origins = [o for r in stored for o in r["AllowedOrigins"]]
    assert stored_origins == _origins(_LIMIT), (
        f"the deployed bucket holds {len(stored)} rule(s) whose origins differ from the template's "
        f"{_LIMIT}: first {stored_origins[:3]!r}, last {stored_origins[-3:]!r}")

    # The same limit through S3 directly, on the deployed bucket: refused, and the rules stay.
    got = _denied(lambda: s3.put_bucket_cors(
        Bucket=at_limit, CORSConfiguration={"CORSRules": [
            {"AllowedMethods": ["GET"], "AllowedOrigins": [o]} for o in _origins(_LIMIT + 1)]}))
    assert got == ("InvalidRequest", _TOO_MANY), f"a direct {_LIMIT + 1}-rule PutBucketCors gave {got!r}"
    kept = [o for r in s3.get_bucket_cors(Bucket=at_limit)["CORSRules"] for o in r["AllowedOrigins"]]
    assert kept == _origins(_LIMIT), f"the refused put changed the stored rules to {len(kept)} origin(s)"

    over = ctx.unique_name("sim2real-xsvc-cors101-")
    over_stack = ctx.unique_name("sim2real-xsvc-cors101-")
    cfn.create_stack(StackName=over_stack, TemplateBody=_template(over, _LIMIT + 1), Tags=labels)
    ctx.on_cleanup(lambda: _remove(cfn, over_stack))
    state = _await(cfn, over_stack)
    assert state == "ROLLBACK_COMPLETE", f"the {_LIMIT + 1}-rule stack settled as {state!r}"
    schema = _schema_events(cfn, over_stack)
    assert schema == [], f"the schema is not what refuses 101 rules, yet it reported {schema!r}"
    statuses = _resource_statuses(cfn, over_stack)
    assert "CREATE_FAILED" in statuses and statuses[-1] == "DELETE_COMPLETE", (
        f"the bucket resource's statuses were {statuses!r}; expected a CREATE_FAILED then cleanup")
    assert _denied(lambda: s3.head_bucket(Bucket=over)) == ("404", "Not Found"), (
        "the rolled-back stack left its bucket in place")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
