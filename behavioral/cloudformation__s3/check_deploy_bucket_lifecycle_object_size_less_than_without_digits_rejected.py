"""deploy-bucket-lifecycle-object-size-less-than-without-digits-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-bucket-lifecycle-object-size-less-than-without-digits-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_RES = "SizedBucket"
_RULE_ID = "small-objects-only"


def _template(bucket: str, size: str) -> str:
    rule = {"Id": _RULE_ID, "Status": "Enabled", "ExpirationInDays": 30, "ObjectSizeLessThan": size}
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                _RES: {
                    "Type": "AWS::S3::Bucket",
                    "Properties": {
                        "BucketName": bucket,
                        "LifecycleConfiguration": {"Rules": [rule]},
                    },
                }
            },
        }
    )


def _await(read, done, what: str, limit_s: float = 300.0):
    """Call read() until done(value) holds; raise naming the last value when time runs out."""
    stop = time.monotonic() + limit_s
    value = None
    while time.monotonic() < stop:
        value = read()
        if done(value):
            return value
        time.sleep(3)
    raise AssertionError(f"{what} did not settle within {limit_s}s; last seen {value!r}")


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete one stack by id; the waiter raises unless it reaches DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 200}
    )


def _validation_failures(cfn, change_set_id: str) -> list[tuple]:
    """Every failed validation event of the change set as (logical id, path, reason)."""
    rows: list[tuple] = []
    req = {"ChangeSetName": change_set_id}
    while True:
        page = cfn.describe_events(**req)
        rows.extend(
            (e.get("LogicalResourceId"), e.get("ValidationPath"), e.get("ValidationStatusReason"))
            for e in page["OperationEvents"]
            if e.get("ValidationStatus") == "FAILED" or e.get("EventType") == "VALIDATION_ERROR"
        )
        token = page.get("NextToken")
        if not token:
            return rows
        req["NextToken"] = token


def _refused(fn) -> tuple:
    """(code, message) fn is refused with; returning normally fails the check."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {reply!r}")


def _new_change_set(cfn, ctx, label: str, body: str) -> dict:
    return cfn.create_change_set(
        StackName=ctx.unique_name(f"sim2real-xsvc-lcsize-{label}-"),
        ChangeSetName=f"sim2real-{label}",
        ChangeSetType="CREATE",
        TemplateBody=body,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lifecycle rule's ObjectSizeLessThan is a digit string: "1024" deploys as a 1024-byte filter
    S3 reports, while a value with no digits fails pre-deployment validation and creates no bucket.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    cs_state = lambda cs_id: lambda: cfn.describe_change_set(ChangeSetName=cs_id)  # noqa: E731
    settled = lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED")  # noqa: E731

    # Legal neighbour: a byte count deploys, and S3 holds it as an integer size filter.
    good_bucket = ctx.unique_name("sim2real-xsvc-lcsize-ok-")
    good = _new_change_set(cfn, ctx, "ok", _template(good_bucket, "1024"))
    ctx.on_cleanup(lambda sid=good["StackId"]: _remove_stack(cfn, sid))
    desc = _await(cs_state(good["Id"]), settled, "control change set")
    assert desc["Status"] == "CREATE_COMPLETE", (
        f"a digit-only size should clear validation, got {desc['Status']!r}: {desc.get('StatusReason')!r}"
    )
    cfn.execute_change_set(ChangeSetName=good["Id"])
    final = _await(
        lambda: cfn.describe_stacks(StackName=good["StackId"])["Stacks"][0]["StackStatus"],
        lambda s: not s.endswith("_IN_PROGRESS"),
        "control stack",
    )
    assert final == "CREATE_COMPLETE", f"control stack should create, got {final!r}"
    rules = s3.get_bucket_lifecycle_configuration(Bucket=good_bucket)["Rules"]
    shaped = [(r["ID"], r["Status"], r["Filter"], r["Expiration"]) for r in rules]
    # The size lands beside an empty prefix under an And filter, as an integer byte count.
    want = [(_RULE_ID, "Enabled", {"And": {"Prefix": "", "ObjectSizeLessThan": 1024}}, {"Days": 30})]
    assert shaped == want, f"lifecycle read back {shaped!r}, expected {want!r}"

    # Refusal: a size written as a word carries no digit at all.
    bad_bucket = ctx.unique_name("sim2real-xsvc-lcsize-bad-")
    bad = _new_change_set(cfn, ctx, "bad", _template(bad_bucket, "small"))
    ctx.on_cleanup(lambda sid=bad["StackId"]: _remove_stack(cfn, sid))
    desc = _await(cs_state(bad["Id"]), settled, "refused change set")
    assert (desc["Status"], desc["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"a size with no digits should fail the change set, got {(desc['Status'], desc['ExecutionStatus'])!r}"
    )
    failures = _validation_failures(cfn, bad["Id"])
    expected = [
        (
            _RES,
            f"/Resources/{_RES}/Properties/LifecycleConfiguration/Rules/0/ObjectSizeLessThan",
            "Property value [small] does not match pattern: [0-9]+",
        )
    ]
    assert failures == expected, f"validation failures: expected {expected!r}, got {failures!r}"
    got = _refused(lambda: s3.head_bucket(Bucket=bad_bucket))
    assert got == ("404", "Not Found"), f"no bucket may exist for the refused template; got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
