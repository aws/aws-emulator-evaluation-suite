"""deploy-s3-bucket-lifecycle-rule-id-over-255-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-s3-bucket-lifecycle-rule-id-over-255-characters-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_STACK_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_LIMIT = 255


def _rule(rule_id: str) -> dict:
    """One enabled lifecycle rule that only aborts stale multipart uploads."""
    return {"Id": rule_id, "Status": "Enabled",
            "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 3}}


def _bucket_template(bucket: str, rule_id: str) -> str:
    return json.dumps({"Resources": {"Store": {
        "Type": "AWS::S3::Bucket",
        "Properties": {"BucketName": bucket,
                       "LifecycleConfiguration": {"Rules": [_rule(rule_id)]},
                       "Tags": _STACK_TAGS},
    }}})


def _remove_stack(cf, stack_id: str) -> None:
    """Delete the stack and block until DELETE_COMPLETE; any other ending raises."""
    cf.delete_stack(StackName=stack_id)
    cf.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _settled_change_set(cf, change_set_id: str, budget_s: float = 240.0) -> dict:
    """DescribeChangeSet once it is CREATE_COMPLETE or FAILED."""
    stop = time.monotonic() + budget_s
    while True:
        cs = cf.describe_change_set(ChangeSetName=change_set_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return cs
        if time.monotonic() > stop:
            raise AssertionError(f"change set still {cs['Status']!r} after {budget_s}s")
        time.sleep(2)


def _validation_failures(cf, change_set_id: str) -> list:
    events = cf.describe_events(ChangeSetName=change_set_id)["OperationEvents"]
    return [(e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
             e.get("ValidationFailureMode"), e.get("ValidationStatusReason"),
             e.get("ValidationPath"))
            for e in events if e.get("EventType") == "VALIDATION_ERROR"]


def _refusal(call) -> tuple:
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A bucket template whose lifecycle rule Id is 256 characters fails pre-deployment validation
    on that path, a 255-character Id deploys and S3 serves it back unchanged, and S3 itself refuses
    a 256-character rule ID on the live bucket while keeping the deployed rule.
    """
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")

    over_id = "x" * (_LIMIT + 1)
    over_bucket = ctx.unique_name("sim2real-xsvc-lcid-over-")
    over = cf.create_change_set(
        StackName=ctx.unique_name("sim2real-xsvc-lcid-over-"), ChangeSetType="CREATE",
        ChangeSetName=ctx.unique_name("sim2real-lcid-over-"), Tags=_STACK_TAGS,
        TemplateBody=_bucket_template(over_bucket, over_id))
    over_stack = over["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cf, over_stack))
    refused = _settled_change_set(cf, over["Id"])
    assert (refused["Status"], refused["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"a 256-character rule Id must fail the change set, got "
        f"{(refused['Status'], refused['ExecutionStatus'])!r}")
    rows = _validation_failures(cf, over["Id"])
    assert rows == [(
        "Store", "PROPERTY_VALIDATION", "FAILED", "FAIL",
        f"#/LifecycleConfiguration/Rules/0/Id: expected maxLength: {_LIMIT}, actual: {_LIMIT + 1}",
        "/Resources/Store/Properties/LifecycleConfiguration/Rules/0/Id",
    )], f"validation rows for the 256-character Id: {rows!r}"
    stack_status = cf.describe_stacks(StackName=over_stack)["Stacks"][0]["StackStatus"]
    assert stack_status == "REVIEW_IN_PROGRESS", f"the refused stack left review: {stack_status!r}"
    never = _refusal(lambda: s3.head_bucket(Bucket=over_bucket))
    assert never == ("404", "Not Found"), f"the refused template's bucket must not exist, head gave {never!r}"

    # The legal neighbour: an Id of exactly the limit deploys.
    at_id = "y" * _LIMIT
    at_bucket = ctx.unique_name("sim2real-xsvc-lcid-at-")
    at = cf.create_change_set(
        StackName=ctx.unique_name("sim2real-xsvc-lcid-at-"), ChangeSetType="CREATE",
        ChangeSetName=ctx.unique_name("sim2real-lcid-at-"), Tags=_STACK_TAGS,
        TemplateBody=_bucket_template(at_bucket, at_id))
    at_stack = at["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cf, at_stack))
    cleared = _settled_change_set(cf, at["Id"])
    assert cleared["Status"] == "CREATE_COMPLETE", (
        f"a 255-character rule Id must clear validation: {cleared['Status']!r}")
    assert _validation_failures(cf, at["Id"]) == [], "a 255-character Id raised validation events"
    cf.execute_change_set(ChangeSetName=at["Id"])
    cf.get_waiter("stack_create_complete").wait(
        StackName=at_stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    served = s3.get_bucket_lifecycle_configuration(Bucket=at_bucket)["Rules"]
    got = [(r.get("ID"), r.get("Status"), r.get("AbortIncompleteMultipartUpload")) for r in served]
    assert got == [(at_id, "Enabled", {"DaysAfterInitiation": 3})], (
        f"S3 must serve the deployed 255-character rule: {[(len(i or ''), s, a) for i, s, a in got]!r}")

    direct = _refusal(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=at_bucket, LifecycleConfiguration={"Rules": [{
            "ID": over_id, "Status": "Enabled", "Filter": {},
            "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 3}}]}))
    assert direct == ("InvalidArgument", "ID length should not exceed allowed limit of 255"), (
        f"S3 PutBucketLifecycleConfiguration with a 256-character ID: {direct!r}")
    kept = [r.get("ID") for r in s3.get_bucket_lifecycle_configuration(Bucket=at_bucket)["Rules"]]
    assert kept == [at_id], f"the refused put changed the rules: {[len(k or '') for k in kept]!r}"

    _remove_stack(cf, at_stack)
    gone = _refusal(lambda: s3.get_bucket_lifecycle_configuration(Bucket=at_bucket))
    assert gone == ("NoSuchBucket", "The specified bucket does not exist"), (
        f"the deployed bucket after its stack delete: {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
