"""deploy-bucket-intelligent-tiering-status-outside-enabled-disabled-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-bucket-intelligent-tiering-status-outside-enabled-disabled-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_STACK_DONE = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"}
_TIERING_STATUS_PATH = "/Resources/Store/Properties/IntelligentTieringConfigurations/0/Status"


def _tiering_template(bucket: str, statuses: list[str]) -> str:
    configs = [
        {
            "Id": f"tier-{i}",
            "Status": status,
            "Prefix": f"tier-{i}/",
            "Tierings": [{"AccessTier": "DEEP_ARCHIVE_ACCESS", "Days": 180}],
        }
        for i, status in enumerate(statuses)
    ]
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Store": {
                    "Type": "AWS::S3::Bucket",
                    "Properties": {
                        "BucketName": bucket,
                        "IntelligentTieringConfigurations": configs,
                        "Tags": [{"Key": "sim2real", "Value": "intelligent-tiering"}],
                    },
                }
            },
        }
    )


def _stack_status(cfn, stack_id: str, budget_s: float = 300.0) -> str:
    """Poll the stack until its create settles; raise if it never does."""
    deadline = time.monotonic() + budget_s
    status = None
    while time.monotonic() < deadline:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _STACK_DONE:
            return status
        time.sleep(3.0)
    raise AssertionError(f"stack create had not settled after {budget_s}s; last status {status!r}")


def _change_set_settled(cfn, cs_id: str, budget_s: float = 180.0) -> dict:
    """Poll a change set until its creation either completes or fails."""
    deadline = time.monotonic() + budget_s
    cs: dict = {}
    while time.monotonic() < deadline:
        cs = cfn.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return cs
        time.sleep(2.0)
    raise AssertionError(f"change set still {cs.get('Status')!r} after {budget_s}s")


def _validation_failures(cfn, cs_id: str) -> list[tuple]:
    """(logical id, validation path, failure mode) of every VALIDATION_ERROR event of a change set."""
    found: list[tuple] = []
    for page in cfn.get_paginator("describe_events").paginate(ChangeSetName=cs_id):
        for event in page["OperationEvents"]:
            if event.get("EventType") == "VALIDATION_ERROR":
                found.append(
                    (
                        event.get("LogicalResourceId"),
                        event.get("ValidationPath"),
                        event.get("ValidationFailureMode"),
                    )
                )
    return found


def _remove_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An Intelligent-Tiering configuration's Status takes exactly Enabled or Disabled: both deploy
    and read back from S3 per configuration, while any other word fails the change set's
    validation at that member and no bucket is ever made.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    stack_tags = [{"Key": "sim2real", "Value": CHECK}]

    kept_bucket = ctx.unique_name("sim2real-xsvc-itier-ok-").lower()
    kept_stack = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-itier-ok-"),
        TemplateBody=_tiering_template(kept_bucket, ["Enabled", "Disabled"]),
        Tags=stack_tags,
    )["StackId"]
    ctx.on_cleanup(lambda sid=kept_stack: _remove_stack(cfn, sid))
    status = _stack_status(cfn, kept_stack)
    assert status == "CREATE_COMPLETE", f"the Enabled/Disabled stack ended {status!r}"
    for config_id, want in (("tier-0", "Enabled"), ("tier-1", "Disabled")):
        got = s3.get_bucket_intelligent_tiering_configuration(Bucket=kept_bucket, Id=config_id)
        read = got["IntelligentTieringConfiguration"]["Status"]
        assert read == want, f"S3 reports configuration {config_id} as {read!r}, declared {want!r}"

    refused_bucket = ctx.unique_name("sim2real-xsvc-itier-no-").lower()
    created = cfn.create_change_set(
        StackName=ctx.unique_name("sim2real-xsvc-itier-no-"),
        ChangeSetName=ctx.unique_name("sim2real-xsvc-itier-cs-"),
        ChangeSetType="CREATE",
        TemplateBody=_tiering_template(refused_bucket, ["Suspended"]),
        Tags=stack_tags,
    )
    ctx.on_cleanup(lambda sid=created["StackId"]: _remove_stack(cfn, sid))
    cs = _change_set_settled(cfn, created["Id"])
    assert (cs["Status"], cs["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"a Status of 'Suspended' left the change set {(cs['Status'], cs['ExecutionStatus'])!r}"
    )
    failures = _validation_failures(cfn, created["Id"])
    assert failures == [("Store", _TIERING_STATUS_PATH, "FAIL")], (
        f"expected one FAIL validation at {_TIERING_STATUS_PATH!r}, got {failures!r}"
    )
    resources = cfn.list_stack_resources(StackName=created["StackId"])["StackResourceSummaries"]
    assert resources == [], f"a refused change set left resources {resources!r}"
    gone = _refusal(lambda: s3.head_bucket(Bucket=refused_bucket))
    assert gone == ("404", "Not Found"), f"the refused bucket answered HEAD with {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
