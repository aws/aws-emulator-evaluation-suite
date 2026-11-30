"""send-command-max-errors-zero-withholds-the-remaining-target."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-command-max-errors-zero-withholds-the-remaining-target"
GROUP = "run-command"
SERVICES = ["ssm"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"
_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_COMMAND_ENDED = {"Success", "Failed", "TimedOut", "Cancelled"}
_INVOCATION_ENDED = {
    "Success", "Failed", "Cancelled", "Terminated", "DeliveryTimedOut", "ExecutionTimedOut",
    "Undeliverable", "InvalidPlatform", "AccessDenied",
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 30.0))


def _node_profile(ctx, iam) -> str:
    """An instance profile whose role lets SSM Agent register the node; returns its name."""
    name = ctx.unique_name("sim2real-mxe-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    tag = [{"Key": "sim2real", "Value": CHECK}]
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_CORE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CORE_POLICY), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=tag)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
        "NoSuchEntity"))
    return name


def _subnet(ctx, ec2) -> str:
    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_INSTANCE_TYPE}; it offers {sorted(offered)!r}"
    return net.subnets[zones[0]]


def _terminate(ec2, ids: list[str], budget_s: float) -> None:
    ec2.terminate_instances(InstanceIds=ids)
    deadline = time.monotonic() + budget_s
    while True:
        rows = ec2.describe_instances(InstanceIds=ids)["Reservations"]
        states = {i["InstanceId"]: i["State"]["Name"] for r in rows for i in r["Instances"]}
        if all(s == "terminated" for s in states.values()):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instances not terminated in {budget_s:.0f}s: {states!r}")
        time.sleep(2)


def _launch_nodes(ctx, ec2, ssm, profile: str, count: int) -> list[str]:
    image = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    subnet = _subnet(ctx, ec2)
    spec = dict(
        ImageId=image, InstanceType=_INSTANCE_TYPE, MinCount=count, MaxCount=count,
        SubnetId=subnet, IamInstanceProfile={"Name": profile},
        MetadataOptions={"HttpTokens": "required"},
        TagSpecifications=[{"ResourceType": "instance", "Tags": [
            {"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-mxe-node-")}]}],
    )
    # A new instance profile becomes usable by EC2 only after IAM propagates it.
    for attempt in range(10):
        try:
            launched = ec2.run_instances(**spec)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    ids = [i["InstanceId"] for i in launched["Instances"]]
    ctx.on_cleanup(lambda held=tuple(ids): _terminate(ec2, list(held), _budget_s(ctx, 400.0)))
    return ids


def _wait_online(ctx, ssm, ids: list[str]) -> None:
    deadline = time.monotonic() + _budget_s(ctx, 600.0)
    while True:
        pages = ssm.get_paginator("describe_instance_information").paginate(
            Filters=[{"Key": "InstanceIds", "Values": ids}])
        online = {i["InstanceId"] for p in pages for i in p["InstanceInformationList"]
                  if i["PingStatus"] == "Online"}
        if online == set(ids):
            return
        assert time.monotonic() < deadline, f"{len(set(ids) - online)} node(s) never came Online"
        time.sleep(2)


def _run_to_end(ctx, ssm, ids: list[str], script: list[str], max_errors: str) -> str:
    command = ssm.send_command(
        DocumentName="AWS-RunShellScript", Targets=[{"Key": "InstanceIds", "Values": ids}],
        Parameters={"commands": script}, MaxConcurrency="1", MaxErrors=max_errors,
        TimeoutSeconds=600, Comment="sim2real error threshold",
    )["Command"]
    deadline = time.monotonic() + _budget_s(ctx, 300.0)
    while True:
        status = ssm.list_commands(CommandId=command["CommandId"])["Commands"][0]["Status"]
        if status in _COMMAND_ENDED:
            return command["CommandId"]
        assert time.monotonic() < deadline, f"command still {status!r} with MaxErrors={max_errors}"
        time.sleep(2)


def _invocations(ssm, command_id: str) -> dict:
    pages = ssm.get_paginator("list_command_invocations").paginate(
        CommandId=command_id, Details=True)
    return {i["InstanceId"]: i for p in pages for i in p["CommandInvocations"]}


def _settled(ctx, ssm, command_id: str, ids: list[str]) -> tuple[dict, dict]:
    """Poll until every node's invocation has a final StatusDetails and the command's counts
    include the Failed ones; returns the command row and the invocations."""
    deadline = time.monotonic() + _budget_s(ctx, 180.0)
    while True:
        command = ssm.list_commands(CommandId=command_id)["Commands"][0]
        rows = _invocations(ssm, command_id)
        details = {r.get("StatusDetails") for r in rows.values()}
        failed = sum(r.get("StatusDetails") == "Failed" for r in rows.values())
        if set(rows) == set(ids) and details <= _INVOCATION_ENDED \
                and command["ErrorCount"] == failed and command["CompletedCount"] >= failed:
            return command, rows
        assert time.monotonic() < deadline, (
            f"invocations never settled: {len(rows)} of {len(ids)} listed, details "
            f"{sorted(map(str, details))!r}, ErrorCount {command['ErrorCount']!r} vs {failed} Failed"
        )
        time.sleep(2)


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data",
                "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """Run one at a time with MaxErrors 0, a failing command never reaches the second node:
    its invocation ends Terminated with no output, while MaxErrors 1 runs and fails on both.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitor-commands.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/send-commands-multiple.html
    """
    ssm = ctx.client("ssm")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")

    profile = _node_profile(ctx, iam)
    ids = _launch_nodes(ctx, ec2, ssm, profile, 2)
    _wait_online(ctx, ssm, ids)

    marker = f"ran-{uuid.uuid4().hex[:12]}"
    script = [f"echo {marker}", "exit 3"]

    control_id = _run_to_end(ctx, ssm, ids, script, "1")
    control, rows = _settled(ctx, ssm, control_id, ids)
    assert (control["Status"], control["ErrorCount"], control["CompletedCount"]) == (
        "Failed", 2, 2
    ), f"MaxErrors=1 command ended {control['Status']!r} errors={control['ErrorCount']!r} " \
       f"completed={control['CompletedCount']!r}"
    for node in rows:
        out = ssm.get_command_invocation(CommandId=control_id, InstanceId=node)
        assert (out["Status"], out["StatusDetails"], out["ResponseCode"]) == ("Failed", "Failed", 3), (
            f"a MaxErrors=1 invocation ended {out['Status']!r}/{out['StatusDetails']!r} "
            f"code {out['ResponseCode']!r}"
        )
        assert out["StandardOutputContent"] == f"{marker}\n", (
            f"a node that ran printed {out['StandardOutputContent']!r}, expected the marker line"
        )

    held_id = _run_to_end(ctx, ssm, ids, script, "0")
    held, rows = _settled(ctx, ssm, held_id, ids)
    details = sorted(r["StatusDetails"] for r in rows.values())
    assert details == ["Failed", "Terminated"], (
        f"MaxErrors=0 invocation details were {details!r}, expected one Failed and one Terminated"
    )
    assert (held["Status"], held["ErrorCount"]) == ("Failed", 1), (
        f"MaxErrors=0 command ended {held['Status']!r} with {held['ErrorCount']!r} error(s)"
    )
    for node, row in rows.items():
        out = ssm.get_command_invocation(CommandId=held_id, InstanceId=node)
        if row["StatusDetails"] == "Failed":
            assert out["StandardOutputContent"] == f"{marker}\n", (
                f"the node that ran printed {out['StandardOutputContent']!r}"
            )
        else:
            assert (out["StatusDetails"], out["StandardOutputContent"]) == ("Terminated", ""), (
                f"the withheld node reports {out['StatusDetails']!r} and printed "
                f"{out['StandardOutputContent']!r}; it should never have run the script"
            )
            assert out["Status"] == row["Status"], (
                f"GetCommandInvocation Status {out['Status']!r} disagrees with "
                f"ListCommandInvocations {row['Status']!r} for the withheld node"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
