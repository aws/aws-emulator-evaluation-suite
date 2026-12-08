"""patch-snapshot-for-a-node-off-node-session-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "patch-snapshot-for-a-node-off-node-session-rejected"
GROUP = "patching"
SERVICES = ["ssm"]

_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_NODE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_COMMAND_ENDED = {"Success", "Failed", "TimedOut", "Cancelled", "Undeliverable", "Terminated"}


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _role_and_profile(ctx, iam, caller_arn: str) -> tuple[str, str]:
    """A node role that EC2 and the caller may both assume, inside an instance profile."""
    name = ctx.unique_name("sim2real-pso-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
         "Action": "sts:AssumeRole"},
        {"Effect": "Allow", "Principal": {"AWS": caller_arn}, "Action": "sts:AssumeRole"},
    ]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_NODE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_NODE_POLICY), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=_TAGS)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
        "NoSuchEntity"))
    return arn, name


def _closed_group(ctx, ec2, vpc_id: str, nodes: list[str]) -> str:
    """A security group of the check's own that admits no inbound traffic."""
    name = ctx.unique_name("sim2real-pso-sg-")
    group = ec2.create_security_group(
        GroupName=name, Description="sim2real node without inbound rules", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}])["GroupId"]

    def drop_group() -> None:
        # A node still shutting down holds the group: wait for it, then delete once.
        try:
            ec2.delete_security_group(GroupId=group)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation":
                raise
        for node in nodes:
            _await_terminated(ctx, ec2, node, 300.0)
        _teardown(lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound")()

    ctx.on_cleanup(drop_group)
    return group


def _await_terminated(ctx, ec2, node: str, cap_s: float) -> None:
    """Poll until EC2 reports the node terminated."""
    deadline = time.monotonic() + _wait_s(ctx, cap_s)
    while True:
        rows = ec2.describe_instances(InstanceIds=[node])["Reservations"]
        state = rows[0]["Instances"][0]["State"]["Name"]
        if state == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"node still {state!r} after its terminate")
        time.sleep(2)


def _terminate(ctx, ec2, node: str) -> None:
    """Terminate the node and wait until EC2 reports it terminated."""
    ec2.terminate_instances(InstanceIds=[node])
    _await_terminated(ctx, ec2, node, 420.0)


def _launch(ctx, ec2, ssm, profile: str, group: str, nodes: list[str]) -> str:
    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_TYPE}; offered: {sorted(offered)!r}"
    image = ssm.get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    spec = dict(
        ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1,
        SubnetId=net.subnets[zones[0]], SecurityGroupIds=[group],
        IamInstanceProfile={"Name": profile}, MetadataOptions={"HttpTokens": "required"},
        TagSpecifications=[{"ResourceType": "instance", "Tags": _TAGS}],
    )
    pause = 2.0
    for attempt in range(10):
        try:
            node = ec2.run_instances(**spec)["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            # A just-created instance profile is not yet visible to EC2.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    nodes.append(node)
    # Cleanup only starts the terminate; the group's teardown waits for the node to go.
    ctx.on_cleanup(_teardown(lambda: ec2.terminate_instances(InstanceIds=[node]),
                             "InvalidInstanceID.NotFound"))
    return node


def _wait_online(ctx, ssm, node: str) -> None:
    deadline = time.monotonic() + _wait_s(ctx, 600.0)
    while True:
        rows = [r for p in ssm.get_paginator("describe_instance_information").paginate(
            Filters=[{"Key": "InstanceIds", "Values": [node]}])
            for r in p["InstanceInformationList"]]
        if rows and rows[0]["PingStatus"] == "Online":
            return
        assert time.monotonic() < deadline, f"node never reported Online: {rows!r}"
        time.sleep(2)


def _session(sts, role_arn: str, session_name: str) -> dict:
    """Keys for a session of the node role; a just-created trust policy takes a moment."""
    pause = 2.0
    for attempt in range(10):
        try:
            keys = sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name)
            keys = keys["Credentials"]
            return {"aws_access_key_id": keys["AccessKeyId"],
                    "aws_secret_access_key": keys["SecretAccessKey"],
                    "aws_session_token": keys["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    raise AssertionError("the node role could not be assumed")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) of the error fn() raises, its instance id reduced to its form;
    an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        message = re.sub(r"\bi-[0-9a-f]{8,17}\b", "i-<id>", exc.response["Error"]["Message"])
        return exc.response["Error"]["Code"], message
    result.pop("ResponseMetadata", None)
    raise AssertionError(f"a session held off the node was served the snapshot: {result!r}")


def _command_ended(ctx, ssm, command_id: str, node: str) -> dict:
    """GetCommandInvocation once it reports an end state; it may not exist right after the send."""
    deadline = time.monotonic() + _wait_s(ctx, 600.0)
    while True:
        try:
            out = ssm.get_command_invocation(CommandId=command_id, InstanceId=node)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvocationDoesNotExist":
                raise
            out = {"Status": "absent"}
        if out["Status"] in _COMMAND_ENDED:
            return out
        assert time.monotonic() < deadline, f"scan command still {out['Status']!r}"
        time.sleep(2)


def _baseline_id(ref: str) -> str:
    """The pb- id of a baseline named by id or by ARN (arn:...:patchbaseline/<id>)."""
    return ref.split(":patchbaseline/", 1)[1] if ref.startswith("arn:") else ref


def _patch_state(ctx, ssm, node: str, snapshot: str) -> dict:
    """The node's patch state once it names the given snapshot."""
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        rows = ssm.describe_instance_patch_states(InstanceIds=[node])["InstancePatchStates"]
        if rows and rows[0].get("SnapshotId") == snapshot:
            return rows[0]
        assert time.monotonic() < deadline, (
            f"patch state never named the scan's snapshot; last: "
            f"{[(r.get('SnapshotId') == snapshot, r.get('Operation')) for r in rows]!r}"
        )
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data", "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """A node's patch snapshot is refused to a session of the node's role held off the node, even one
    named for the node, while a patch scan on the node gets that snapshot and records its id.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetDeployablePatchSnapshotForInstance.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/patch-manager-aws-runpatchbaseline.html
    """
    ssm = ctx.client("ssm")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    caller = sts.get_caller_identity()["Arn"]
    role_arn, profile = _role_and_profile(ctx, iam, caller)
    nodes: list[str] = []
    group = _closed_group(ctx, ec2, ctx.network().vpc_id, nodes)
    node = _launch(ctx, ec2, ssm, profile, group, nodes)
    _wait_online(ctx, ssm, node)

    snapshot = str(uuid.uuid4())
    off_node = ctx.client("ssm", creds=_session(sts, role_arn, node))
    expected = ("AccessDeniedException", "Instance Id i-<id> doesn't match the credentials")
    got = _refusal(lambda: off_node.get_deployable_patch_snapshot_for_instance(
        InstanceId=node, SnapshotId=snapshot))
    assert got == expected, f"expected {expected!r}, got {got!r}"

    # Control: the node's own agent fetches the snapshot for a scan under that snapshot id.
    command_id = ssm.send_command(
        DocumentName="AWS-RunPatchBaseline", InstanceIds=[node], TimeoutSeconds=600,
        Parameters={"Operation": ["Scan"], "SnapshotId": [snapshot],
                    "RebootOption": ["NoReboot"]},
        Comment="sim2real patch scan",
    )["Command"]["CommandId"]
    scan = _command_ended(ctx, ssm, command_id, node)
    assert (scan["Status"], scan["ResponseCode"]) == ("Success", 0), (
        f"scan ended {scan['Status']!r} code {scan['ResponseCode']!r}: "
        f"{scan.get('StandardErrorContent', '')[-200:]!r}"
    )

    state = _patch_state(ctx, ssm, node, snapshot)
    # An AWS-provided default baseline is named by its ARN; the patch state names it by its id.
    default = ssm.get_default_patch_baseline(OperatingSystem="AMAZON_LINUX_2023")["BaselineId"]
    same = _baseline_id(state["BaselineId"]) == _baseline_id(default)
    assert (state["Operation"], same) == ("Scan", True), (
        f"patch state was operation {state['Operation']!r}; its baseline is the default "
        f"AMAZON_LINUX_2023 baseline: {same!r} (ARN forms: "
        f"{state['BaselineId'].startswith('arn:')!r}, {default.startswith('arn:')!r})"
    )

    again = _refusal(lambda: off_node.get_deployable_patch_snapshot_for_instance(
        InstanceId=node, SnapshotId=snapshot))
    assert again == expected, f"after the scan, expected {expected!r}, got {again!r}"

    _terminate(ctx, ec2, node)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
