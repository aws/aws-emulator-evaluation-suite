"""deploy-change-set-lifecycle-object-size-filter-non-numeric-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-change-set-lifecycle-object-size-filter-non-numeric-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_TAGGING = [{"Key": "sim2real", "Value": CHECK}]
_SIZE_PATH = "/Resources/Archive/Properties/LifecycleConfiguration/Rules/0/ObjectSizeGreaterThan"


def _template(name: str, min_size: str) -> str:
    """A bucket with one enabled rule expiring objects above ``min_size`` bytes after a year."""
    rule = {
        "Id": "large-objects",
        "Status": "Enabled",
        "ObjectSizeGreaterThan": min_size,
        "ExpirationInDays": 365,
    }
    archive = {
        "Type": "AWS::S3::Bucket",
        "Properties": {
            "BucketName": name,
            "LifecycleConfiguration": {"Rules": [rule]},
            "Tags": _TAGGING,
        },
    }
    return json.dumps({"Resources": {"Archive": archive}})


def _await_change_set(cfn, cs_arn: str) -> dict:
    deadline = time.monotonic() + 240.0
    while True:
        cs = cfn.describe_change_set(ChangeSetName=cs_arn)
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set never settled; last status {cs['Status']!r}")
        time.sleep(3)


def _await_stack(cfn, stack_arn: str, limit_s: float = 300.0) -> str:
    deadline = time.monotonic() + limit_s
    while True:
        status = cfn.describe_stacks(StackName=stack_arn)["Stacks"][0]["StackStatus"]
        if "IN_PROGRESS" not in status:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack never settled; last status {status!r}")
        time.sleep(3)


def _teardown_stack(cfn, stack_arn: str) -> None:
    cfn.delete_stack(StackName=stack_arn)
    end = _await_stack(cfn, stack_arn, limit_s=420.0)
    if end != "DELETE_COMPLETE":
        raise RuntimeError(f"deleting {stack_arn} ended at {end!r}")


def _errors(cfn, cs_arn: str) -> list[tuple]:
    """Each VALIDATION_ERROR event as (logical id, type, status, mode, path)."""
    found: list[tuple] = []
    token = None
    while True:
        kw = {"ChangeSetName": cs_arn, **({"NextToken": token} if token else {})}
        page = cfn.describe_events(**kw)
        found += [
            (e.get("LogicalResourceId"), e.get("ResourceType"), e.get("ValidationStatus"),
             e.get("ValidationFailureMode"), e.get("ValidationPath"))
            for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR"
        ]
        token = page.get("NextToken")
        if not token:
            return found


def _client_error(call) -> tuple:
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got a response: {out!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lifecycle rule whose ObjectSizeGreaterThan holds no digit fails change-set property
    validation at that member and creates no bucket; a numeric size executes and S3 then reports
    the rule filtering on that byte count.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")

    numeric_bucket = ctx.unique_name("sim2real-xsvc-lcsz-ok-")
    numeric = cfn.create_change_set(
        StackName=ctx.unique_name("sim2real-xsvc-lcsz-ok-"),
        ChangeSetName=ctx.unique_name("lcsz-ok-"),
        ChangeSetType="CREATE",
        TemplateBody=_template(numeric_bucket, "1048576"),
        Tags=_TAGGING,
    )
    numeric_stack = numeric["StackId"]
    ctx.on_cleanup(lambda: _teardown_stack(cfn, numeric_stack))
    cs = _await_change_set(cfn, numeric["Id"])
    assert (cs["Status"], cs["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"numeric size: change set is {cs['Status']!r}/{cs['ExecutionStatus']!r}"
    )
    noise = _errors(cfn, numeric["Id"])
    assert noise == [], f"numeric size raised validation errors {noise!r}"
    cfn.execute_change_set(ChangeSetName=numeric["Id"])
    final = _await_stack(cfn, numeric_stack)
    assert final == "CREATE_COMPLETE", f"numeric size: stack finished {final!r}"
    rules = s3.get_bucket_lifecycle_configuration(Bucket=numeric_bucket)["Rules"]
    summary = [(r.get("ID"), r.get("Status"), r.get("Filter"), r.get("Expiration")) for r in rules]
    # CloudFormation sends a size-only rule as an And filter with an empty prefix.
    size_filter = {"And": {"Prefix": "", "ObjectSizeGreaterThan": 1048576}}
    assert summary == [
        ("large-objects", "Enabled", size_filter, {"Days": 365})
    ], f"lifecycle rules read back as {summary!r}"

    wordy_bucket = ctx.unique_name("sim2real-xsvc-lcsz-bad-")
    wordy = cfn.create_change_set(
        StackName=ctx.unique_name("sim2real-xsvc-lcsz-bad-"),
        ChangeSetName=ctx.unique_name("lcsz-bad-"),
        ChangeSetType="CREATE",
        TemplateBody=_template(wordy_bucket, "one-megabyte"),
        Tags=_TAGGING,
    )
    wordy_stack = wordy["StackId"]
    ctx.on_cleanup(lambda: _teardown_stack(cfn, wordy_stack))
    cs = _await_change_set(cfn, wordy["Id"])
    assert (cs["Status"], cs["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"non-numeric size: change set is {cs['Status']!r}/{cs['ExecutionStatus']!r}"
    )
    got = _errors(cfn, wordy["Id"])
    expected = [("Archive", "AWS::S3::Bucket", "FAILED", "FAIL", _SIZE_PATH)]
    assert got == expected, f"non-numeric size: validation errors {got!r}, expected {expected!r}"

    held = cfn.describe_stacks(StackName=wordy_stack)["Stacks"][0]["StackStatus"]
    assert held == "REVIEW_IN_PROGRESS", f"non-numeric size: stack moved to {held!r}"
    missing = _client_error(lambda: s3.head_bucket(Bucket=wordy_bucket))
    assert missing == ("404", "Not Found"), f"non-numeric size: bucket probe gave {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
