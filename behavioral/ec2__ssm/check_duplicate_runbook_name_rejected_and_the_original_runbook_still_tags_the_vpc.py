"""duplicate-runbook-name-rejected-and-the-original-runbook-still-tags-the-vpc."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "duplicate-runbook-name-rejected-and-the-original-runbook-still-tags-the-vpc"
GROUP = "documents"
SERVICES = ["ec2", "ssm"]

_MARK = "sim2real-runbook-mark"
_TERMINAL = {"Success", "Failed", "Cancelled", "TimedOut", "CompletedWithFailure"}


def _runbook(mark: str) -> str:
    """An Automation runbook that writes ``mark`` as a tag on the VPC it is given."""
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "Writes a marker tag on one VPC.",
        "parameters": {"VpcId": {"type": "String"}},
        "mainSteps": [{
            "name": "markVpc",
            "action": "aws:executeAwsApi",
            "inputs": {
                "Service": "ec2",
                "Api": "CreateTags",
                "Resources": ["{{ VpcId }}"],
                "Tags": [{"Key": _MARK, "Value": mark}],
            },
        }],
    })


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an acceptance fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call was accepted: {got!r}")


def _gone_ok(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run_undo


def _wait_for(ctx, read, done, what: str, cap_s: float):
    left = ctx.time_left()
    limit = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    end = time.monotonic() + limit
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what}: last read {value!r} after {limit:.0f}s")
        time.sleep(2)


def _lookup(ssm, name: str) -> str:
    """The document's status, or the error code DescribeDocument answers once it is gone."""
    try:
        return ssm.describe_document(Name=name)["Document"]["Status"]
    except ClientError as exc:
        return exc.response["Error"]["Code"]


def _active(ctx, ssm, name: str) -> dict:
    return _wait_for(
        ctx, lambda: ssm.describe_document(Name=name)["Document"],
        lambda d: d["Status"] in ("Active", "Failed"), f"runbook {name} status", 120.0,
    )


def _run_and_read_mark(ctx, ssm, ec2, name: str, vpc: str) -> str:
    execution = ssm.start_automation_execution(DocumentName=name, Parameters={"VpcId": [vpc]})
    run = _wait_for(
        ctx,
        lambda: ssm.get_automation_execution(
            AutomationExecutionId=execution["AutomationExecutionId"])["AutomationExecution"],
        lambda e: e["AutomationExecutionStatus"] in _TERMINAL, "automation execution", 240.0,
    )
    assert run["AutomationExecutionStatus"] == "Success", (
        f"runbook {name} ended {run['AutomationExecutionStatus']!r}: {run.get('FailureMessage')!r}"
    )
    marks = ec2.describe_tags(Filters=[
        {"Name": "resource-id", "Values": [vpc]}, {"Name": "key", "Values": [_MARK]},
    ])["Tags"]
    return [t["Value"] for t in marks]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDocument under a name already taken is refused DocumentAlreadyExists and leaves the
    first runbook as it was: running it still writes the first content's tag on the VPC.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_CreateDocument.html
    """
    ssm, ec2 = ctx.client("ssm"), ctx.client("ec2")
    name = ctx.unique_name("sim2real-xsvc-runbook-")

    vpc = ec2.create_vpc(CidrBlock="10.88.0.0/24", TagSpecifications=[{
        "ResourceType": "vpc",
        "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}],
    }])["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))

    first = ssm.create_document(
        Name=name, Content=_runbook("first"), DocumentType="Automation", DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DocumentDescription"]
    ctx.on_cleanup(_gone_ok(lambda: ssm.delete_document(Name=name), "InvalidDocument"))
    assert _active(ctx, ssm, name)["Status"] == "Active", f"runbook {name} never became Active"

    got = _refusal(lambda: ssm.create_document(
        Name=name, Content=_runbook("second"), DocumentType="Automation", DocumentFormat="JSON",
    ))
    assert got == ("DocumentAlreadyExists", f"Document with same name {name} already exists"), (
        f"a second CreateDocument under the same name answered {got!r}"
    )

    kept = ssm.describe_document(Name=name)["Document"]
    assert (kept["Hash"], kept["LatestVersion"], kept["DefaultVersion"]) == (
        first["Hash"], "1", "1"), (
        f"the refused call changed the runbook: hash equal {kept['Hash'] == first['Hash']}, "
        f"latest {kept['LatestVersion']!r}, default {kept['DefaultVersion']!r}"
    )
    marks = _run_and_read_mark(ctx, ssm, ec2, name, vpc)
    assert marks == ["first"], f"running the kept runbook left VPC marker tags {marks!r}"

    # Once the name is free again, the identical request is accepted and its content runs.
    ssm.delete_document(Name=name)
    _wait_for(
        ctx, lambda: _lookup(ssm, name), lambda code: code == "InvalidDocument",
        f"runbook {name} deletion", 60.0,
    )
    second = ssm.create_document(
        Name=name, Content=_runbook("second"), DocumentType="Automation", DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DocumentDescription"]
    assert second["Hash"] != first["Hash"], "the second content hashed the same as the first"
    assert _active(ctx, ssm, name)["Status"] == "Active", f"recreated runbook {name} not Active"
    marks = _run_and_read_mark(ctx, ssm, ec2, name, vpc)
    assert marks == ["second"], f"running the recreated runbook left VPC marker tags {marks!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
