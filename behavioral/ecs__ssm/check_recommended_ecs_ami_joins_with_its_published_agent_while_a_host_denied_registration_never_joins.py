"""recommended-ecs-ami-joins-with-its-published-agent-while-a-host-denied-registration-never-joins."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recommended-ecs-ami-joins-with-its-published-agent-while-a-host-denied-registration-never-joins"
GROUP = "container-instances"
SERVICES = ["ecs", "ssm"]

#: AWS-owned public parameters for the Amazon ECS-optimized Amazon Linux 2 image.
_RECOMMENDED = "/aws/service/ecs/optimized-ami/amazon-linux-2/recommended"
_IMAGE_ID = f"{_RECOMMENDED}/image_id"
_TYPE = "t3.micro"
_JOIN_S = 600.0
_GONE_S = 400.0
_AGENT_ACTIONS = [
    "ecs:DeregisterContainerInstance", "ecs:DiscoverPollEndpoint", "ecs:Poll",
    "ecs:StartTelemetrySession", "ecs:Submit*", "ecs:UpdateContainerInstancesState",
]
_TRUST = json.dumps({"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole",
}]})


def _gone_ok(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run_undo


def _bounded(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 60.0))


def _poll(ctx, read, done, what: str, cap_s: float):
    limit = _bounded(ctx, cap_s)
    end = time.monotonic() + limit
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what}: last read {value!r} after {limit:.0f}s")
        time.sleep(2)


def _host_role(ctx, iam, name: str, actions: list[str]) -> str:
    """A role and instance profile for one host whose inline policy grants ``actions``."""
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST,
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="agent", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
    }))
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(RoleName=name, PolicyName="agent"),
                            "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                            "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_gone_ok(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
        "NoSuchEntity"))
    return name


def _launch(ec2, ami: str, subnet: str, group: str, profile: str, cluster: str, label: str) -> str:
    """One host joining ``cluster``; a fresh instance profile is retried while IAM propagates."""
    user_data = f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n"
    for attempt in range(8):
        try:
            return ec2.run_instances(
                ImageId=ami, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
                SecurityGroupIds=[group], IamInstanceProfile={"Name": profile},
                UserData=base64.b64encode(user_data.encode()).decode(),
                MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=[{"ResourceType": "instance", "Tags": [
                    {"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]}],
            )["Instances"][0]["InstanceId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _terminate(ctx, ec2, ids: list[str]) -> None:
    ec2.terminate_instances(InstanceIds=ids)
    _poll(ctx, lambda: [i["State"]["Name"] for r in ec2.describe_instances(InstanceIds=ids)[
        "Reservations"] for i in r["Instances"]],
        lambda states: all(s == "terminated" for s in states), "host termination", _GONE_S)


def _drop_cluster(ecs, cluster: str) -> None:
    for page in ecs.get_paginator("list_container_instances").paginate(cluster=cluster):
        for arn in page["containerInstanceArns"]:
            ecs.deregister_container_instance(cluster=cluster, containerInstance=arn, force=True)
    ecs.delete_cluster(cluster=cluster)


def _joined(ecs, cluster: str) -> list[dict]:
    arns = [a for page in ecs.get_paginator("list_container_instances").paginate(cluster=cluster)
            for a in page["containerInstanceArns"]]
    if not arns:
        return []
    return ecs.describe_container_instances(cluster=cluster, containerInstances=arns)[
        "containerInstances"]


@tags("axis:negative-delivery", "cap:c3", "cap:c5", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """A host from the recommended ECS-optimized image joins the cluster running the agent version
    and image id the parameter publishes; its twin, denied RegisterContainerInstance, never joins.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/retrieve-ecs-optimized_AMI.html
    """
    ssm, ecs = ctx.client("ssm"), ctx.client("ecs")
    ec2, iam = ctx.client("ec2"), ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-ecsami-")

    resp = ssm.get_parameters(Names=[_RECOMMENDED, _IMAGE_ID])
    assert resp.get("InvalidParameters", []) == [], f"unresolved: {resp.get('InvalidParameters')!r}"
    found = {p["Name"]: p for p in resp["Parameters"]}
    meta = found[_RECOMMENDED]
    assert (meta["Type"], meta["DataType"]) == ("String", "text"), (
        f"{_RECOMMENDED} Type and DataType were {(meta['Type'], meta['DataType'])!r}"
    )
    published = json.loads(meta["Value"])
    ami = published["image_id"]
    assert re.fullmatch(r"ami-[0-9a-f]{17}", ami), f"the metadata's image_id is {ami!r}"
    assert re.fullmatch(r"ami-[0-9a-f]{17}", found[_IMAGE_ID]["Value"]), (
        f"the image_id sub-parameter is {found[_IMAGE_ID]['Value']!r}"
    )
    assert found[_IMAGE_ID]["Value"] == ami, (
        f"image_id sub-parameter {found[_IMAGE_ID]['Value']!r} differs from the metadata's {ami!r}"
    )

    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_TYPE}; offered {sorted(offered)!r}"
    subnet = net.subnets[zones[0]]

    group = ec2.create_security_group(
        GroupName=base, Description="ECS hosts, no ingress", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_security_group(GroupId=group),
                            "InvalidGroup.NotFound"))

    allowed = _host_role(ctx, iam, f"{base}-ok", ["ecs:RegisterContainerInstance", *_AGENT_ACTIONS])
    denied = _host_role(ctx, iam, f"{base}-no", list(_AGENT_ACTIONS))

    cluster = ecs.create_cluster(clusterName=base, tags=[{"key": "sim2real", "value": CHECK}])[
        "cluster"]["clusterName"]
    ctx.on_cleanup(lambda: _drop_cluster(ecs, cluster))

    hosts: list[str] = []
    ctx.on_cleanup(lambda: hosts and _terminate(ctx, ec2, list(hosts)))
    hosts.append(_launch(ec2, ami, subnet, group, allowed, cluster, f"{base}-ok"))
    hosts.append(_launch(ec2, ami, subnet, group, denied, cluster, f"{base}-no"))
    good, bad = hosts

    started = time.monotonic()
    # A host is listed as soon as it registers; its agent reports its version just after.
    members = _poll(ctx, lambda: _joined(ecs, cluster),
                    lambda m: any(h.get("versionInfo", {}).get("agentVersion") for h in m),
                    f"a host joining {cluster} and reporting its agent", _JOIN_S)
    latency = time.monotonic() - started
    joined = [h["ec2InstanceId"] for h in members]
    assert joined == [good], (
        f"members were {['denied' if i == bad else 'allowed' if i == good else 'unknown' for i in joined]!r}"
    )
    host = members[0]
    attrs = {a["name"]: a.get("value") for a in host.get("attributes", [])}
    got = (host["versionInfo"].get("agentVersion"), attrs.get("ecs.ami-id"))
    assert got == (published["ecs_agent_version"], ami), (
        f"the joined host reports (agent, image) {got!r}; the parameter publishes "
        f"{(published['ecs_agent_version'], ami)!r}"
    )

    # The denied host booted alongside the allowed one; hold its absence for three join times.
    window = max(10.0, 3 * latency)
    end = time.monotonic() + min(window, _bounded(ctx, _GONE_S))
    while time.monotonic() < end:
        intruders = [m["ec2InstanceId"] for m in _joined(ecs, cluster) if m["ec2InstanceId"] != good]
        assert intruders == [], f"the host denied RegisterContainerInstance joined: {len(intruders)}"
        time.sleep(2)

    _terminate(ctx, ec2, list(hosts))
    hosts.clear()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
