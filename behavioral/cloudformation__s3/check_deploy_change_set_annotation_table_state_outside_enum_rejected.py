"""deploy-change-set-annotation-table-state-outside-enum-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-change-set-annotation-table-state-outside-enum-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_STATE_PATH = (
    "/Resources/Catalogued/Properties/MetadataConfiguration/AnnotationTableConfiguration"
    "/ConfigurationState"
)


def _template(bucket: str, annotation_state: str) -> str:
    metadata = {
        "JournalTableConfiguration": {"RecordExpiration": {"Expiration": "DISABLED"}},
        "AnnotationTableConfiguration": {"ConfigurationState": annotation_state},
    }
    resource = {
        "Type": "AWS::S3::Bucket",
        "Properties": {"BucketName": bucket, "MetadataConfiguration": metadata, "Tags": _LABEL},
    }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": {"Catalogued": resource}})


def _review(cfn, change_set: str) -> dict:
    """The change set once CloudFormation has finished building or refusing it."""
    limit = time.monotonic() + 240.0
    while True:
        out = cfn.describe_change_set(ChangeSetName=change_set)
        if out["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return out
        if time.monotonic() > limit:
            raise AssertionError(f"change set did not settle: {out['Status']!r}")
        time.sleep(3)


def _drop_stack(cfn, stack: str) -> None:
    """Delete a stack that never executed and wait for DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack)
    limit = time.monotonic() + 300.0
    while True:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > limit:
            raise RuntimeError(f"stack {stack} delete ended at {status!r}")
        time.sleep(3)


def _validation_failures(cfn, change_set: str) -> list[tuple]:
    collected: list[tuple] = []
    args = {"ChangeSetName": change_set}
    while True:
        resp = cfn.describe_events(**args)
        for event in resp["OperationEvents"]:
            if event.get("EventType") != "VALIDATION_ERROR":
                continue
            collected.append((event.get("LogicalResourceId"), event.get("ResourceType"),
                              event.get("ValidationStatus"), event.get("ValidationFailureMode"),
                              event.get("ValidationPath")))
        if "NextToken" not in resp:
            return collected
        args["NextToken"] = resp["NextToken"]


def _rejection(call) -> tuple:
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"call was not refused: {resp!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An annotation table ConfigurationState other than ENABLED or DISABLED fails change-set
    property validation at that member, while DISABLED in the same metadata template clears it;
    neither change set provisions a bucket.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")

    # The control change set is reviewed only: executing it would provision metadata tables.
    plain_bucket = ctx.unique_name("sim2real-xsvc-annot-ok-")
    plain = cfn.create_change_set(
        StackName=ctx.unique_name("sim2real-xsvc-annot-ok-"),
        ChangeSetName=ctx.unique_name("annot-ok-"),
        ChangeSetType="CREATE",
        TemplateBody=_template(plain_bucket, "DISABLED"),
        Tags=_LABEL,
    )
    plain_stack = plain["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(cfn, plain_stack))
    reviewed = _review(cfn, plain["Id"])
    assert (reviewed["Status"], reviewed["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"DISABLED state: change set is {reviewed['Status']!r}/{reviewed['ExecutionStatus']!r}"
    )
    planned = [(c["ResourceChange"]["Action"], c["ResourceChange"]["LogicalResourceId"])
               for c in reviewed["Changes"]]
    assert planned == [("Add", "Catalogued")], f"DISABLED state: planned changes {planned!r}"
    clean = _validation_failures(cfn, plain["Id"])
    assert clean == [], f"DISABLED state raised validation errors {clean!r}"

    odd_bucket = ctx.unique_name("sim2real-xsvc-annot-bad-")
    odd = cfn.create_change_set(
        StackName=ctx.unique_name("sim2real-xsvc-annot-bad-"),
        ChangeSetName=ctx.unique_name("annot-bad-"),
        ChangeSetType="CREATE",
        TemplateBody=_template(odd_bucket, "PAUSED"),
        Tags=_LABEL,
    )
    odd_stack = odd["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(cfn, odd_stack))
    refused = _review(cfn, odd["Id"])
    assert (refused["Status"], refused["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"PAUSED state: change set is {refused['Status']!r}/{refused['ExecutionStatus']!r}"
    )
    failures = _validation_failures(cfn, odd["Id"])
    want = [("Catalogued", "AWS::S3::Bucket", "FAILED", "FAIL", _STATE_PATH)]
    assert failures == want, f"PAUSED state: validation errors {failures!r}, expected {want!r}"

    for stack, bucket in ((plain_stack, plain_bucket), (odd_stack, odd_bucket)):
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        assert status == "REVIEW_IN_PROGRESS", f"an unexecuted stack moved to {status!r}"
        probe = _rejection(lambda b=bucket: s3.head_bucket(Bucket=b))
        assert probe == ("404", "Not Found"), f"an unexecuted bucket name answered {probe!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
