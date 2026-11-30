"""command-invocation-reports-success-with-the-script-output-the-node-computed."""
from __future__ import annotations

import hashlib
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "command-invocation-reports-success-with-the-script-output-the-node-computed"
GROUP = "run-command"
SERVICES = ["ssm"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"
_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_INVOCATION_ENDED = {"Success", "Failed", "TimedOut", "Cancelled"}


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
    name = ctx.unique_name("sim2real-cio-")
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
            {"Key": "Name", "Value": ctx.unique_name("sim2real-cio-node-")}]}],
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


def _invocation_when_ended(ctx, ssm, command_id: str, node: str) -> dict:
    """GetCommandInvocation once it reports an end state; it may not exist right after the send."""
    deadline = time.monotonic() + _budget_s(ctx, 300.0)
    while True:
        try:
            out = ssm.get_command_invocation(CommandId=command_id, InstanceId=node)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvocationDoesNotExist":
                raise
            out = {"Status": "absent"}
        if out["Status"] in _INVOCATION_ENDED:
            return out
        assert time.monotonic() < deadline, f"invocation still {out['Status']!r}"
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data",
                "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """A Run Command invocation ends Success with exit code 0 and the exact standard output the
    node computed from the check's input, and every view of the command agrees on it.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitor-commands.html
    """
    ssm = ctx.client("ssm")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")

    profile = _node_profile(ctx, iam)
    (node,) = _launch_nodes(ctx, ec2, ssm, profile, 1)
    _wait_online(ctx, ssm, [node])

    nonce = uuid.uuid4().hex[:16]
    left, right = int(nonce[:4], 16), int(nonce[4:8], 16)
    script = [
        f"printf '%s' '{nonce}' | sha256sum | cut -c1-20",
        f"echo $(( {left} * {right} ))",
        f"printf '%s' '{nonce}' | rev",
    ]
    expected = (
        f"{hashlib.sha256(nonce.encode()).hexdigest()[:20]}\n{left * right}\n{nonce[::-1]}"
    )

    command_id = ssm.send_command(
        DocumentName="AWS-RunShellScript", InstanceIds=[node],
        Parameters={"commands": script}, TimeoutSeconds=600, Comment="sim2real computed output",
    )["Command"]["CommandId"]

    out = _invocation_when_ended(ctx, ssm, command_id, node)
    assert (out["Status"], out["StatusDetails"], out["ResponseCode"]) == ("Success", "Success", 0), (
        f"invocation ended {out['Status']!r}/{out['StatusDetails']!r} code {out['ResponseCode']!r}: "
        f"{out.get('StandardErrorContent')!r}"
    )
    assert out["StandardOutputContent"] == expected, (
        f"standard output was {out['StandardOutputContent']!r}, expected {expected!r}"
    )
    assert out["StandardErrorContent"] == "", f"standard error was {out['StandardErrorContent']!r}"

    plugin = ssm.get_command_invocation(
        CommandId=command_id, InstanceId=node, PluginName="aws:runShellScript")
    assert (plugin["Status"], plugin["StandardOutputContent"]) == ("Success", expected), (
        f"the runShellScript plugin view was {plugin['Status']!r} with "
        f"{plugin['StandardOutputContent']!r}"
    )

    command = ssm.list_commands(CommandId=command_id)["Commands"][0]
    assert (command["Status"], command["CompletedCount"], command["ErrorCount"]) == (
        "Success", 1, 0
    ), f"ListCommands reported {command['Status']!r} completed={command['CompletedCount']!r} " \
       f"errors={command['ErrorCount']!r}"
    rows = [i for p in ssm.get_paginator("list_command_invocations").paginate(
        CommandId=command_id, Details=True) for i in p["CommandInvocations"]]
    assert len(rows) == 1 and rows[0]["InstanceId"] == node, (
        f"ListCommandInvocations returned {len(rows)} invocation(s) for a one-node command"
    )
    plugins = rows[0]["CommandPlugins"]
    assert [(p["Name"], p["Status"], p["ResponseCode"], p["Output"]) for p in plugins] == [
        ("aws:runShellScript", "Success", 0, expected)
    ], f"ListCommandInvocations plugin rows were {plugins!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
