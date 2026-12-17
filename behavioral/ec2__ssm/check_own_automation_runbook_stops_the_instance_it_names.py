"""own-automation-runbook-stops-the-instance-it-names."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "own-automation-runbook-stops-the-instance-it-names"
GROUP = "automation"
SERVICES = ["ec2", "ssm"]

_IMAGE_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_ENDED = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithFailure", "Rejected"}


def _guarded(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise naming ``what`` with the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last {value!r}")
        time.sleep(2)


def _state(ec2, instance_id: str) -> str:
    """The instance's state name; a launch EC2 does not list yet reads as not-yet-visible."""
    try:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "not-yet-visible"
        raise
    return found[0]["Instances"][0]["State"]["Name"]


def _retire(ec2, instance_id: str) -> None:
    """Terminate the instance and wait until it is terminated, so its subnet can go."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    _wait_for(lambda: _state(ec2, instance_id), lambda s: s == "terminated", "termination", 600)


def _remove_subnet(ec2, subnet_id: str) -> None:
    """Delete the subnet, waiting out a terminated instance's network interface for a bounded time."""
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))


def _launch(ctx, ec2, ssm, label: str) -> str:
    """A tagged t3.micro in a VPC and subnet of its own; every teardown registered as it is made."""
    tag = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]
    vpc_id = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_guarded(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.61.1.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}]
                                  )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _remove_subnet(ec2, subnet_id))
    image_id = ssm.get_parameter(Name=_IMAGE_PARAMETER)["Parameter"]["Value"]
    instance_id = ec2.run_instances(
        ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=[{"ResourceType": "instance", "Tags": tag},
                           {"ResourceType": "volume", "Tags": tag}],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _retire(ec2, instance_id))
    _wait_for(lambda: _state(ec2, instance_id), lambda s: s == "running", "the instance running", 600)
    return instance_id


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartAutomationExecution returns the id of an execution of the caller's own runbook; that
    execution reaches Success and the instance its changeInstanceState step names is then stopped.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-changestate.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-xsvc-stoprb-")
    instance_id = _launch(ctx, ec2, ssm, name)

    content = {
        "schemaVersion": "0.3",
        "description": "Stop one instance and wait until it is stopped.",
        "parameters": {"InstanceId": {"type": "String"}},
        "mainSteps": [{
            "name": "stopInstance",
            "action": "aws:changeInstanceState",
            "inputs": {"InstanceIds": ["{{ InstanceId }}"], "DesiredState": "stopped"},
        }],
    }
    ssm.create_document(Name=name, Content=json.dumps(content), DocumentType="Automation",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_guarded(lambda: ssm.delete_document(Name=name), "InvalidDocument"))
    _wait_for(lambda: ssm.describe_document(Name=name)["Document"]["Status"],
              lambda s: s == "Active", "the runbook becoming Active", 120)

    execution_id = ssm.start_automation_execution(
        DocumentName=name, Parameters={"InstanceId": [instance_id]})["AutomationExecutionId"]
    assert _UUID.match(execution_id), f"AutomationExecutionId has shape {len(execution_id)} chars, not a UUID"

    run_info = _wait_for(lambda: ssm.get_automation_execution(
        AutomationExecutionId=execution_id)["AutomationExecution"],
        lambda e: e["AutomationExecutionStatus"] in _ENDED, "the execution ending", 600)
    assert run_info["AutomationExecutionId"] == execution_id, "GetAutomationExecution named another execution"
    assert run_info["DocumentName"] == name, f"the execution ran {run_info['DocumentName']!r}, not the runbook"
    assert run_info["AutomationExecutionStatus"] == "Success", (
        f"the execution ended {run_info['AutomationExecutionStatus']!r}: {run_info.get('FailureMessage')!r}")
    steps = [(s["StepName"], s["Action"], s["StepStatus"]) for s in run_info["StepExecutions"]]
    assert steps == [("stopInstance", "aws:changeInstanceState", "Success")], f"steps were {steps!r}"

    listed = ssm.describe_automation_executions(
        Filters=[{"Key": "ExecutionId", "Values": [execution_id]}])["AutomationExecutionMetadataList"]
    assert [m["AutomationExecutionId"] for m in listed] == [execution_id], (
        f"the ExecutionId filter listed {len(listed)} execution(s) instead of the one started")

    final = _wait_for(lambda: _state(ec2, instance_id), lambda s: s in ("stopped", "terminated"),
                      "the instance settling", 300)
    assert final == "stopped", f"after the runbook the instance is {final!r}, expected 'stopped'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
