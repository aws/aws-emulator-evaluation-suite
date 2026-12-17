"""start-instances-on-a-terminated-instance-rejected-directly-and-through-a-runbook."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-instances-on-a-terminated-instance-rejected-directly-and-through-a-runbook"
GROUP = "automation"
SERVICES = ["ec2", "ssm"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SIZE = "t3.micro"
_FINAL = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithFailure", "Rejected"}


def _tolerant(undo, *not_found: str):
    """Run ``undo()`` at cleanup; any error but the named not-found codes propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, ok, label: str, budget_s: float):
    """Return ``read()`` once ``ok`` accepts it; raise with ``label`` and the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: still {seen!r} after {budget_s:.0f}s")
        time.sleep(2)


def _instance_state(ec2, instance_id: str) -> str:
    """The state name, or not-yet-visible while EC2 does not list a fresh launch."""
    try:
        reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "not-yet-visible"
        raise
    return reservations[0]["Instances"][0]["State"]["Name"]


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _poll(lambda: _instance_state(ec2, instance_id), lambda s: s == "terminated", "terminating", 600)


def _drop_subnet(ec2, subnet_id: str) -> None:
    """Delete the subnet; a lingering interface gets a bounded, backed-off wait."""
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


def _refusal(call):
    """``(code, message)`` of a refused call; an accepted call raises."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted: {accepted!r}")


def _execute(ssm, document: str, instance_id: str) -> dict:
    """Start the runbook on one instance and return the execution once it has ended."""
    started = ssm.start_automation_execution(DocumentName=document,
                                             Parameters={"InstanceId": [instance_id]})
    execution_id = started["AutomationExecutionId"]
    return _poll(lambda: ssm.get_automation_execution(AutomationExecutionId=execution_id)[
        "AutomationExecution"], lambda e: e["AutomationExecutionStatus"] in _FINAL,
        "the runbook execution", 300)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartInstances on a running instance is accepted as a no-op, while on a terminated one it is
    refused with IncorrectInstanceState, and a runbook step making the same call fails on that code.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/errors-overview.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    label = ctx.unique_name("sim2real-xsvc-startrb-")
    tags_ = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]

    vpc_id = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tags_}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_tolerant(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_SIZE]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {_SIZE}; offerings were {sorted(offered)!r}"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.62.4.0/24", AvailabilityZone=usable[0],
                                  TagSpecifications=[{"ResourceType": "subnet", "Tags": tags_}]
                                  )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_subnet(ec2, subnet_id))
    instance_id = ec2.run_instances(
        ImageId=ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"], InstanceType=_SIZE,
        MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=[{"ResourceType": "instance", "Tags": tags_},
                           {"ResourceType": "volume", "Tags": tags_}],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ec2, instance_id))
    _poll(lambda: _instance_state(ec2, instance_id), lambda s: s == "running", "launching", 600)

    runbook = {
        "schemaVersion": "0.3",
        "parameters": {"InstanceId": {"type": "String"}},
        "mainSteps": [{
            "name": "startIt",
            "action": "aws:executeAwsApi",
            "inputs": {"Service": "ec2", "Api": "StartInstances", "InstanceIds": ["{{ InstanceId }}"]},
        }],
    }
    ssm.create_document(Name=label, Content=json.dumps(runbook), DocumentType="Automation",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_tolerant(lambda: ssm.delete_document(Name=label), "InvalidDocument"))
    _poll(lambda: ssm.describe_document(Name=label)["Document"]["Status"], lambda s: s == "Active",
          "the runbook activating", 120)

    # Legal neighbour: a running instance is accepted, directly and through the runbook.
    change = ec2.start_instances(InstanceIds=[instance_id])["StartingInstances"][0]
    assert (change["PreviousState"]["Name"], change["CurrentState"]["Name"]) == ("running", "running"), (
        f"StartInstances on a running instance reported {change['PreviousState']!r} -> "
        f"{change['CurrentState']!r}")
    control = _execute(ssm, label, instance_id)
    assert control["AutomationExecutionStatus"] == "Success", (
        f"the runbook on a running instance ended {control['AutomationExecutionStatus']!r}")

    _terminate(ec2, instance_id)
    code, message = _refusal(lambda: ec2.start_instances(InstanceIds=[instance_id]))
    shown = message.replace(instance_id, "<instance>")
    assert code == "IncorrectInstanceState", (
        f"StartInstances on a terminated instance answered {code!r} ({shown!r})")
    head, tail = "The instance '", "' is not in a state from which it can be started."
    assert message.startswith(head) and message.endswith(tail), (
        f"the IncorrectInstanceState message {shown!r} does not say the instance cannot be started")
    assert message[len(head):-len(tail)] == instance_id, (
        "the IncorrectInstanceState message names another instance than the terminated one")

    failed = _execute(ssm, label, instance_id)
    assert failed["AutomationExecutionStatus"] == "Failed", (
        f"the runbook on a terminated instance ended {failed['AutomationExecutionStatus']!r}")
    steps = failed["StepExecutions"]
    assert [(s["StepName"], s["StepStatus"]) for s in steps] == [("startIt", "Failed")], (
        f"the steps ended {[(s['StepName'], s['StepStatus']) for s in steps]!r}")
    step_message = steps[0].get("FailureMessage", "")
    assert "IncorrectInstanceState" in step_message, (
        f"the failed step reported {step_message.replace(instance_id, '<instance>')!r}, "
        "which does not carry IncorrectInstanceState")

    after = _instance_state(ec2, instance_id)
    assert after == "terminated", f"after both refused starts the instance is {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
