"""update-container-agent-on-a-windows-instance-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-container-agent-on-a-windows-instance-rejected"
GROUP = "container-agent"
SERVICES = ["ecs"]

_WINDOWS_AMI = "/aws/service/ami-windows-latest/Windows_Server-2022-English-Core-ECS_Optimized/image_id"
_LINUX_AMI = "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"
_WINDOWS_TYPE = "t3.small"
_LINUX_TYPE = "t3.micro"
_TAG_VALUE = "agent-update-windows"
# A Windows instance boots and starts its agent in minutes, not seconds.
_JOIN_BUDGET_S = 1200.0

# What the container agent itself calls to join a cluster and report state.
_AGENT_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": [
            "ecs:RegisterContainerInstance",
            "ecs:DeregisterContainerInstance",
            "ecs:DiscoverPollEndpoint",
            "ecs:Poll",
            "ecs:StartTelemetrySession",
            "ecs:Submit*",
            "ecs:UpdateContainerInstancesState",
            "ecs:TagResource",
        ],
        "Resource": "*",
    }],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {budget_s:.0f}s, last read {value!r}")
        # Back off: an instance boots for minutes, and the call count stays small.
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected UpdateContainerAgent to be refused, but it answered {result!r}")


def _instance_profile(ctx, iam) -> str:
    """A role and instance profile that let the container agent join the cluster; returns its ARN."""
    name = ctx.unique_name("sim2real-agentwin-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}])
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="agent", PolicyDocument=json.dumps(_AGENT_POLICY))
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="agent"),
                             "NoSuchEntity"))
    arn = iam.create_instance_profile(InstanceProfileName=name)["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_instance_profile(InstanceProfileName=n),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.remove_role_from_instance_profile(InstanceProfileName=n, RoleName=n),
        "NoSuchEntity"))
    return arn


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _launch(ctx, ec2, *, image: str, kind: str, subnet: str, group: str, profile: str,
            user_data: str) -> str:
    """One tagged instance; a new instance profile is refused until IAM has propagated it."""
    for attempt in range(10):
        try:
            reply = ec2.run_instances(
                ImageId=image, InstanceType=kind, MinCount=1, MaxCount=1,
                SubnetId=subnet, SecurityGroupIds=[group], IamInstanceProfile={"Arn": profile},
                UserData=user_data,
                TagSpecifications=[{"ResourceType": t, "Tags": [{"Key": "sim2real", "Value": _TAG_VALUE}]}
                                   for t in ("instance", "volume")],
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    instance_id = reply["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda i=instance_id: _terminate(ec2, i), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), (
        f"RunInstances answered an instance id of length {len(instance_id)} outside the documented form"
    )
    return instance_id


def _joined(ecs, cluster: str) -> dict:
    """The cluster's ACTIVE, connected container instances keyed by EC2 instance id."""
    arns = []
    for page in ecs.get_paginator("list_container_instances").paginate(cluster=cluster):
        arns.extend(page["containerInstanceArns"])
    if not arns:
        return {}
    found = ecs.describe_container_instances(cluster=cluster, containerInstances=arns)["containerInstances"]
    return {c["ec2InstanceId"]: c for c in found if c["status"] == "ACTIVE" and c["agentConnected"]}


def _deregister_all(ecs, cluster: str) -> None:
    """Deregister every container instance still listed in the check's own cluster."""
    arns = []
    for page in ecs.get_paginator("list_container_instances").paginate(cluster=cluster):
        arns.extend(page["containerInstanceArns"])
    for arn in arns:
        ecs.deregister_container_instance(cluster=cluster, containerInstance=arn, force=True)


def _os_type(instance: dict) -> str | None:
    return next((a.get("value") for a in instance.get("attributes", []) if a["name"] == "ecs.os-type"), None)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateContainerAgent does not apply to a Windows container instance: it is refused there
    and its agent update status stays unset, while a Linux instance is answered on its agent version.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_UpdateContainerAgent.html
    """
    ecs, ec2, iam, ssm = ctx.client("ecs"), ctx.client("ec2"), ctx.client("iam"), ctx.client("ssm")

    cluster = ctx.unique_name("sim2real-agentwin-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": _TAG_VALUE}])
    ctx.on_cleanup(_teardown(lambda c=cluster: ecs.delete_cluster(cluster=c), "ClusterNotFoundException"))
    # Runs after the instances are terminated, so the cluster holds no instance when it is deleted.
    ctx.on_cleanup(lambda c=cluster: _deregister_all(ecs, c))

    profile = _instance_profile(ctx, iam)
    windows_ami = ssm.get_parameter(Name=_WINDOWS_AMI)["Parameter"]["Value"]
    linux_ami = ssm.get_parameter(Name=_LINUX_AMI)["Parameter"]["Value"]

    net = ctx.network()
    offered = {}
    for kind in (_WINDOWS_TYPE, _LINUX_TYPE):
        offered[kind] = {o["Location"] for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [kind]}])["InstanceTypeOfferings"]}
    usable = [z for z in net.availability_zones if all(z in o for o in offered.values())]
    assert usable, f"no zone of the network offers both {_WINDOWS_TYPE} and {_LINUX_TYPE}: {offered!r}"
    subnet = net.subnets[usable[0]]

    windows_id = _launch(
        ctx, ec2, image=windows_ami, kind=_WINDOWS_TYPE, subnet=subnet, group=net.security_group_id,
        profile=profile,
        user_data=f"<powershell>\nInitialize-ECSAgent -Cluster '{cluster}'\n</powershell>\n",
    )
    linux_id = _launch(
        ctx, ec2, image=linux_ami, kind=_LINUX_TYPE, subnet=subnet, group=net.security_group_id,
        profile=profile,
        user_data=f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n",
    )

    left = ctx.time_left()
    left = 1800.0 if left is None else left
    hosts = _wait_for(
        lambda: _joined(ecs, cluster),
        lambda h: windows_id in h and linux_id in h,
        budget_s=max(60.0, min(_JOIN_BUDGET_S, left - 360.0)),
        what="both instances join the cluster with a connected agent",
    )
    win_ci, lin_ci = hosts[windows_id], hosts[linux_id]
    instance_arn = re.compile(
        rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{re.escape(ctx.account)}:container-instance/"
        rf"{re.escape(cluster)}/[0-9a-f]+"
    )
    for label, ci in (("Windows", win_ci), ("Linux", lin_ci)):
        assert instance_arn.fullmatch(ci["containerInstanceArn"]), (
            f"the {label} container instance ARN is not a container-instance ARN of the check's own cluster"
        )
    assert (_os_type(win_ci), _os_type(lin_ci)) == ("windows", "linux"), (
        f"ecs.os-type attributes were {(_os_type(win_ci), _os_type(lin_ci))!r}"
    )

    refused = _refusal(lambda: ecs.update_container_agent(
        cluster=cluster, containerInstance=win_ci["containerInstanceArn"]))
    assert refused == ("ClientException", "Update not supported on Windows operating system."), (
        f"UpdateContainerAgent on the Windows instance answered {refused!r}"
    )

    # The Linux twin passes the operating-system gate and reaches the agent-version decision.
    control = _refusal(lambda: ecs.update_container_agent(
        cluster=cluster, containerInstance=lin_ci["containerInstanceArn"]))
    assert control == ("NoUpdateAvailableException", "There is no update available for your container agent."), (
        f"UpdateContainerAgent on the Linux instance answered {control!r}"
    )

    after = ecs.describe_container_instances(
        cluster=cluster, containerInstances=[win_ci["containerInstanceArn"]])["containerInstances"]
    assert len(after) == 1 and after[0]["status"] == "ACTIVE", (
        f"the Windows instance read back as {[(c['status'], c['agentConnected']) for c in after]!r}"
    )
    assert after[0].get("agentUpdateStatus") is None, (
        f"the refused update left agentUpdateStatus {after[0].get('agentUpdateStatus')!r} on the Windows instance"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
