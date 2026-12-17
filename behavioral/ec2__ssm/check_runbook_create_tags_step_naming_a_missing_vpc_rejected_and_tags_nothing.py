"""runbook-create-tags-step-naming-a-missing-vpc-rejected-and-tags-nothing."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "runbook-create-tags-step-naming-a-missing-vpc-rejected-and-tags-nothing"
GROUP = "automation"
SERVICES = ["ec2", "ssm"]

_ENDED = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess", "CompletedWithFailure"}
# Well-formed, and never issued: EC2 ids are hex counters that never take this value.
_MISSING_VPC = "vpc-00000000000000000"


def _undo(fn, *gone: str):
    """Cleanup calling ``fn``; any error except the resource's not-found codes is raised."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    budget = cap_s if left is None else max(10.0, min(cap_s, left - 30.0))
    return time.monotonic() + budget


def _runbook() -> str:
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "Tag every VPC it is given with one key in a single EC2 request",
        "parameters": {
            "VpcIds": {"type": "StringList"},
            "Key": {"type": "String", "allowedPattern": "^[a-z-]{1,32}$"},
        },
        "mainSteps": [{
            "name": "stampAll",
            "action": "aws:createTags",
            "maxAttempts": 1,
            "inputs": {
                "ResourceType": "EC2",
                "ResourceIds": "{{ VpcIds }}",
                "Tags": [{"Key": "{{ Key }}", "Value": "set"}],
            },
        }],
    })


def _wait_active(ctx, ssm, name: str) -> None:
    end = _deadline(ctx, 120.0)
    while True:
        status = ssm.describe_document(Name=name)["Document"]["Status"]
        if status == "Active":
            return
        assert status == "Creating", f"runbook {name} went to status {status!r}"
        assert time.monotonic() < end, f"runbook {name} stayed {status!r}"
        time.sleep(2)


def _run_to_end(ctx, ssm, name: str, vpc_ids: list[str], key: str) -> dict:
    run_id = ssm.start_automation_execution(DocumentName=name, Parameters={"VpcIds": vpc_ids, "Key": [key]})[
        "AutomationExecutionId"
    ]
    end = _deadline(ctx, 240.0)
    while True:
        ex = ssm.get_automation_execution(AutomationExecutionId=run_id)["AutomationExecution"]
        if ex["AutomationExecutionStatus"] in _ENDED:
            return ex
        assert time.monotonic() < end, f"the run stayed {ex['AutomationExecutionStatus']!r}"
        time.sleep(2)


def _vpc_tags(ec2, vpc_id: str) -> dict:
    return {t["Key"]: t["Value"] for t in ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0].get("Tags", [])}


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A runbook createTags step whose ids include a VPC that does not exist fails with EC2's
    InvalidID for that id and tags none of them, while the same step on the real VPC alone tags it.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-createtag.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-xsvc-tagmiss-")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.64.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": CHECK},
                                                            {"Key": "Name", "Value": name}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned id of shape {len(vpc_id)} chars"

    ssm.create_document(Name=name, Content=_runbook(), DocumentType="Automation", DocumentFormat="JSON",
                        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_undo(lambda n=name: ssm.delete_document(Name=n), "InvalidDocument"))
    _wait_active(ctx, ssm, name)

    control = _run_to_end(ctx, ssm, name, [vpc_id], "control-mark")
    assert control["AutomationExecutionStatus"] == "Success", (
        f"the run on the real VPC alone ended {control['AutomationExecutionStatus']!r}: "
        f"{control.get('FailureMessage')!r}"
    )
    end = _deadline(ctx, 60.0)
    while _vpc_tags(ec2, vpc_id).get("control-mark") != "set":
        assert time.monotonic() < end, "the control run's tag never appeared on the VPC"
        time.sleep(2)

    refused = _run_to_end(ctx, ssm, name, [vpc_id, _MISSING_VPC], "mixed-mark")
    steps = refused["StepExecutions"]
    assert refused["AutomationExecutionStatus"] == "Failed", (
        f"the run naming a missing VPC ended {refused['AutomationExecutionStatus']!r}"
    )
    assert [(s["StepName"], s["StepStatus"]) for s in steps] == [("stampAll", "Failed")], (
        f"steps were {[(s['StepName'], s['StepStatus']) for s in steps]!r}"
    )
    details = steps[0].get("FailureDetails", {})
    data = details.get("Details", {})
    assert (details.get("FailureStage"), details.get("FailureType")) == ("Invocation", "Action"), (
        f"the step failed at {details.get('FailureStage')!r}/{details.get('FailureType')!r}"
    )
    called = (data.get("ServiceName"), data.get("APIName"), data.get("StatusCode"))
    assert called == (["ec2"], ["CreateTags"], ["400"]), f"the step names the refused call as {called!r}"
    messages = data.get("ExceptionMessage", [])
    assert len(messages) == 1, f"the step reports {len(messages)} EC2 messages"
    message = messages[0]
    assert message.startswith(
        f"The ID '{_MISSING_VPC}' is not valid (Service: AmazonEC2; Status Code: 400; Error Code: InvalidID; Request ID: "
    ) and message.endswith("; Proxy: null)"), f"EC2's message as the step reports it is {message!r}"
    quoted = message.split("Error Code: ", 1)[1].split(";", 1)[0]
    assert data.get("ErrorCode") == [quoted], (
        f"the step's ErrorCode field {data.get('ErrorCode')!r} is not the code its message quotes ({quoted!r})"
    )
    after = _vpc_tags(ec2, vpc_id)
    assert "mixed-mark" not in after and after.get("control-mark") == "set", (
        f"after the refused step the real VPC carries tag keys {sorted(after)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
