"""change-set-access-point-vpc-id-over-1024-characters-passes-validation."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-set-access-point-vpc-id-over-1024-characters-passes-validation"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]


def _access_point(bucket: str, vpc_id: str) -> str:
    point = {"Type": "AWS::S3::AccessPoint",
             "Properties": {"Bucket": bucket, "VpcConfiguration": {"VpcId": vpc_id}}}
    return json.dumps({"Resources": {"Gate": point}})


def _await_change_set(cfn, cs_id: str, budget_s: float = 240.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        seen = cfn.describe_change_set(ChangeSetName=cs_id, IncludePropertyValues=True)
        if seen["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"change set stayed {seen['Status']!r} for {budget_s}s")
        time.sleep(3)


def _await_deleted(cfn, stack_id: str, budget_s: float = 300.0) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in ("DELETE_COMPLETE", "DELETE_FAILED"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack stayed {status!r} for {budget_s}s while deleting")
        time.sleep(5)


def _cleanup(cfn, cs_id: str, stack_id: str):
    """DeleteChangeSet, then DeleteStack on its review stack; anything but deleted raises."""

    def undo() -> None:
        _await_change_set(cfn, cs_id)
        try:
            cfn.delete_change_set(ChangeSetName=cs_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ChangeSetNotFound":
                raise
        cfn.delete_stack(StackName=stack_id)
        final = _await_deleted(cfn, stack_id)
        if final != "DELETE_COMPLETE":
            raise AssertionError(f"review stack ended {final!r}")

    return undo


def _errors(cfn, cs_id: str) -> list:
    found: list = []
    token = None
    while True:
        page = (cfn.describe_events(ChangeSetName=cs_id, NextToken=token) if token
                else cfn.describe_events(ChangeSetName=cs_id))
        found.extend(e.get("ValidationPath") for e in page["OperationEvents"]
                     if e.get("EventType") == "VALIDATION_ERROR")
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CREATE change set whose AWS::S3::AccessPoint VpcConfiguration.VpcId runs to 1,025
    characters, past the type schema's 1,024 maxLength, is not refused: like a 1,024-character
    VpcId it reaches CREATE_COMPLETE and AVAILABLE and proposes the VpcId as written.
    """
    cfn = ctx.client("cloudformation")
    bucket = ctx.unique_name("sim2real-xsvc-apvpc-")

    for size in (1024, 1025):
        vpc_id = "vpc-" + "0" * (size - 4)
        made = cfn.create_change_set(
            StackName=ctx.unique_name("sim2real-xsvc-apvpc-"),
            ChangeSetName=ctx.unique_name("apvpc-"),
            ChangeSetType="CREATE",
            TemplateBody=_access_point(bucket, vpc_id),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_cleanup(cfn, made["Id"], made["StackId"]))

        seen = _await_change_set(cfn, made["Id"])
        state = (seen["Status"], seen["ExecutionStatus"])
        assert state == ("CREATE_COMPLETE", "AVAILABLE"), (
            f"a {size}-character VpcId ended the change set {state!r}: {seen.get('StatusReason')!r}"
        )
        paths = _errors(cfn, made["Id"])
        assert paths == [], f"a {size}-character VpcId reported validation errors at {paths!r}"

        assert len(seen["Changes"]) == 1, f"expected one proposed change, got {len(seen['Changes'])}"
        change = seen["Changes"][0]["ResourceChange"]
        assert (change["Action"], change["ResourceType"]) == ("Add", "AWS::S3::AccessPoint"), (
            f"the proposed change is {change['Action']!r} of {change['ResourceType']!r}"
        )
        props = json.loads(change["AfterContext"])["Properties"]
        assert props == {"Bucket": bucket, "VpcConfiguration": {"VpcId": vpc_id}}, (
            f"the proposed properties differ from the template: VpcId of "
            f"{len(props.get('VpcConfiguration', {}).get('VpcId', ''))} characters"
        )

        stacks = cfn.describe_stacks(StackName=made["StackId"])["Stacks"]
        assert stacks[0]["StackStatus"] == "REVIEW_IN_PROGRESS", (
            f"the review stack is {stacks[0]['StackStatus']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
