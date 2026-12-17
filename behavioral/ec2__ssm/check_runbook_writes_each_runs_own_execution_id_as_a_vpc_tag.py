"""runbook-writes-each-runs-own-execution-id-as-a-vpc-tag."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "runbook-writes-each-runs-own-execution-id-as-a-vpc-tag"
GROUP = "automation"
SERVICES = ["ec2", "ssm"]

_RUN_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_ENDED = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess", "CompletedWithFailure"}
_KEY = "automation-run"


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
        "description": "Stamp the run's own execution id onto the VPC it is given",
        "parameters": {"VpcId": {"type": "String", "allowedPattern": "^vpc-[0-9a-f]{8,17}$"}},
        "mainSteps": [{
            "name": "stamp",
            "action": "aws:createTags",
            "inputs": {
                "ResourceType": "EC2",
                "ResourceIds": ["{{ VpcId }}"],
                "Tags": [{"Key": _KEY, "Value": "{{ automation:EXECUTION_ID }}"}],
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


def _run_to_end(ctx, ssm, name: str, vpc_id: str) -> tuple[str, dict]:
    run_id = ssm.start_automation_execution(DocumentName=name, Parameters={"VpcId": [vpc_id]})[
        "AutomationExecutionId"
    ]
    assert isinstance(run_id, str) and _RUN_ID.fullmatch(run_id), (
        f"AutomationExecutionId is not a lowercase UUID ({len(str(run_id))} chars)"
    )
    end = _deadline(ctx, 240.0)
    while True:
        ex = ssm.get_automation_execution(AutomationExecutionId=run_id)["AutomationExecution"]
        if ex["AutomationExecutionStatus"] in _ENDED:
            return run_id, ex
        assert time.monotonic() < end, f"the run stayed {ex['AutomationExecutionStatus']!r}"
        time.sleep(2)


def _tag_on(ctx, ec2, vpc_id: str, want: str) -> str | None:
    """The VPC's run tag once it reads ``want``; the last value read if it never does."""
    end = _deadline(ctx, 60.0)
    while True:
        got = {t["Key"]: t["Value"] for t in ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0].get("Tags", [])}
        value = got.get(_KEY)
        if value == want or time.monotonic() >= end:
            return value
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The id StartAutomationExecution returns is the run's own: a runbook writing
    automation:EXECUTION_ID onto a VPC leaves that id there, and a second run replaces it with its own.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-variables.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-xsvc-runid-")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.61.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": CHECK},
                                                            {"Key": "Name", "Value": name}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned id of shape {len(vpc_id)} chars"

    ssm.create_document(Name=name, Content=_runbook(), DocumentType="Automation", DocumentFormat="JSON",
                        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_undo(lambda n=name: ssm.delete_document(Name=n), "InvalidDocument"))
    _wait_active(ctx, ssm, name)

    first_id, first = _run_to_end(ctx, ssm, name, vpc_id)
    assert first["AutomationExecutionStatus"] == "Success", (
        f"the first run ended {first['AutomationExecutionStatus']!r}: {first.get('FailureMessage')!r}"
    )
    seen = _tag_on(ctx, ec2, vpc_id, first_id)
    assert seen == first_id, (
        f"after the first run the VPC's {_KEY} tag is {'absent' if seen is None else 'another value'}, "
        "not the id StartAutomationExecution returned"
    )

    second_id, second = _run_to_end(ctx, ssm, name, vpc_id)
    assert second_id != first_id, "two StartAutomationExecution calls returned the same id"
    assert second["AutomationExecutionStatus"] == "Success", (
        f"the second run ended {second['AutomationExecutionStatus']!r}: {second.get('FailureMessage')!r}"
    )
    seen = _tag_on(ctx, ec2, vpc_id, second_id)
    assert seen == second_id, (
        f"after the second run the tag is {'the first run id' if seen == first_id else 'another value'}, "
        "not the second run's id"
    )
    filtered = ec2.describe_tags(Filters=[{"Name": "resource-id", "Values": [vpc_id]},
                                          {"Name": "key", "Values": [_KEY]}])["Tags"]
    assert [t["Value"] for t in filtered] == [second_id], (
        f"DescribeTags lists {len(filtered)} {_KEY} tag(s) on the VPC, expected only the second run's"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
