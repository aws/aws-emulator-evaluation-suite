"""attribute-listing-pages-one-name-across-instances."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attribute-listing-pages-one-name-across-instances"
GROUP = "pagination"
SERVICES = ["ecs"]

_AMI_PARAMETER = "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"
_INSTANCE_TYPE = "t3.micro"
_REGISTER_BUDGET_S = 900
_TAG = {"Key": "sim2real", "Value": CHECK}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap_s: float, floor_s: float = 60.0) -> float:
    """A monotonic deadline no later than the runner's own stop, but never under ``floor_s``."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(floor_s, min(cap_s, left - 120.0))
    return time.monotonic() + budget


def _make_instance_role(ctx, iam) -> str:
    """An EC2 instance profile whose role lets the container agent register and poll."""
    name = ctx.unique_name("sim2real-behav-ecsattr-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    agent = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "ecs:RegisterContainerInstance",
                    "ecs:DeregisterContainerInstance",
                    "ecs:DiscoverPollEndpoint",
                    "ecs:Poll",
                    "ecs:StartTelemetrySession",
                    "ecs:UpdateContainerInstancesState",
                    "ecs:Submit*",
                    "ecs:TagResource",
                    "ec2:DescribeTags",
                ],
                "Resource": "*",
            }
        ],
    }
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="container-agent", PolicyDocument=json.dumps(agent))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="container-agent"), "NoSuchEntity")
    )
    iam.create_instance_profile(InstanceProfileName=name, Tags=[_TAG])
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
            "NoSuchEntity",
        )
    )
    return name


def _delete_group(ec2, group_id: str) -> None:
    """Delete a security group, waiting out the network interfaces terminated instances release."""
    delay = 2.0
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _terminate(ctx, ec2, instance_ids: list[str]) -> None:
    """Terminate the instances and wait until every one reads terminated."""
    ec2.terminate_instances(InstanceIds=instance_ids)
    deadline = _deadline(ctx, 600.0)
    while True:
        reservations = ec2.describe_instances(InstanceIds=instance_ids)["Reservations"]
        states = {i["InstanceId"]: i["State"]["Name"] for r in reservations for i in r["Instances"]}
        if all(states.get(i) == "terminated" for i in instance_ids):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instances not terminated before the cleanup budget ran out: {states!r}")
        time.sleep(2.0)


def _launch(ctx, ec2, ssm, profile: str, cluster: str, group_id: str, count: int) -> list[str]:
    """Launch ``count`` ECS-optimized instances that join ``cluster``; their termination is registered."""
    network = ctx.network()
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = [z for z in network.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_INSTANCE_TYPE}: zones {network.availability_zones!r}"
    subnet = network.subnets[zones[0]]
    image = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    user_data = f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n"
    delay = 2.0
    for attempt in range(10):
        try:
            reservation = ec2.run_instances(
                ImageId=image,
                InstanceType=_INSTANCE_TYPE,
                MinCount=count,
                MaxCount=count,
                SubnetId=subnet,
                SecurityGroupIds=[group_id],
                IamInstanceProfile={"Name": profile},
                UserData=user_data,
                MetadataOptions={"HttpTokens": "required", "HttpPutResponseHopLimit": 2},
                TagSpecifications=[
                    {"ResourceType": "instance", "Tags": [_TAG, {"Key": "Name", "Value": cluster}]},
                    {"ResourceType": "volume", "Tags": [_TAG]},
                ],
            )
            break
        except ClientError as exc:
            # A fresh instance profile is refused until IAM has propagated it to EC2.
            message = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or "instance profile" not in message.lower():
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    ids = [i["InstanceId"] for i in reservation["Instances"]]
    ctx.on_cleanup(lambda ids=tuple(ids): _terminate(ctx, ec2, list(ids)))
    return ids


def _all_arns(ecs, cluster: str) -> list[str]:
    """Every container instance ARN of ``cluster``, following the service's own paging."""
    arns: list[str] = []
    kwargs = {"cluster": cluster}
    while True:
        page = ecs.list_container_instances(**kwargs)
        arns += page["containerInstanceArns"]
        if not page.get("nextToken"):
            return arns
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A custom attribute put on two container instances lists one per page at a page size of 1:
    the first page carries a token, and the page it returns holds the other target with none.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ListAttributes.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")

    profile = _make_instance_role(ctx, iam)

    cluster = ctx.unique_name("sim2real-behav-ecsattr-")
    made = ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])["cluster"]
    assert made["clusterName"] == cluster and made["status"] == "ACTIVE", f"CreateCluster returned {made!r}"
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    group_id = ec2.create_security_group(
        GroupName=cluster,
        Description="attribute targets with no inbound access",
        VpcId=ctx.network().vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [_TAG]}],
    )["GroupId"]
    assert group_id.startswith("sg-"), f"CreateSecurityGroup returned {group_id!r}"
    ctx.on_cleanup(lambda gid=group_id: _delete_group(ec2, gid))

    instance_ids = _launch(ctx, ec2, ssm, profile, cluster, group_id, count=2)
    assert len(instance_ids) == 2, f"RunInstances returned {instance_ids!r}"

    deadline = _deadline(ctx, _REGISTER_BUDGET_S)
    while True:
        targets = _all_arns(ecs, cluster)
        if len(targets) >= 2:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"only {len(targets)} of 2 instances registered with the cluster in time")
        time.sleep(2.0)
    prefix = f"arn:aws:ecs:{ctx.region}:{ctx.account}:container-instance/{cluster}/"
    assert all(t.startswith(prefix) and len(t) > len(prefix) for t in targets), (
        f"container instance ARNs are not under the cluster: {targets!r}"
    )
    for target in targets:
        ctx.on_cleanup(
            _teardown(
                lambda t=target: ecs.deregister_container_instance(cluster=cluster, containerInstance=t, force=True),
                "ClusterNotFoundException",
            )
        )

    name = "rack.position"
    wanted = {target: f"slot-{n}" for n, target in enumerate(sorted(targets), start=1)}
    put = ecs.put_attributes(
        cluster=cluster,
        attributes=[
            {"name": name, "value": value, "targetType": "container-instance", "targetId": target}
            for target, value in wanted.items()
        ],
    )["attributes"]
    assert {(a["targetId"], a["value"]) for a in put} == set(wanted.items()), f"PutAttributes echoed {put!r}"

    described = ecs.describe_container_instances(cluster=cluster, containerInstances=targets)["containerInstances"]
    seen = {
        c["containerInstanceArn"]: [a.get("value") for a in c["attributes"] if a["name"] == name]
        for c in described
    }
    assert seen == {t: [v] for t, v in wanted.items()}, f"the instances carry {seen!r}, expected {wanted!r}"

    query = {"cluster": cluster, "targetType": "container-instance", "attributeName": name, "maxResults": 1}
    first = ecs.list_attributes(**query)
    assert len(first["attributes"]) == 1, f"first page held {first['attributes']!r}"
    token = first.get("nextToken")
    assert token, f"a full first page of 1 of 2 attributes carried no nextToken: {first!r}"

    second = ecs.list_attributes(**query, nextToken=token)
    assert len(second["attributes"]) == 1, f"second page held {second['attributes']!r}"
    assert "nextToken" not in second, f"the last page still carried a nextToken: {second.get('nextToken')!r}"

    paged = [(a["targetId"], a["name"], a["value"]) for a in first["attributes"] + second["attributes"]]
    assert len({p[0] for p in paged}) == 2, f"one target appeared on both pages: {paged!r}"
    assert sorted(paged) == sorted((t, name, v) for t, v in wanted.items()), (
        f"the pages held {sorted(paged)!r}, expected {sorted(wanted.items())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
