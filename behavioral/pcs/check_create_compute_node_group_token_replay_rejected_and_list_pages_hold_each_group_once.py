"""create-compute-node-group-token-replay-rejected-and-list-pages-hold-each-group-once."""
from __future__ import annotations

import ipaddress
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-compute-node-group-token-replay-rejected-and-list-pages-hold-each-group-once"
GROUP = "pagination"
SERVICES = ["pcs"]

_SLURM = "25.11"
_NODE_TYPE = "c5.large"
_SHARED = ("arn", "clusterId", "createdAt", "id", "modifiedAt", "name", "status")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) fn is refused with; an unexpected success raises, naming the answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CreateComputeNodeGroup replayed with its client token is refused as a duplicate name; pages of
    one hold each group once, join to the unpaged list and match GetComputeNodeGroup; an unissued
    token is refused.
    """
    pcs = ctx.client("pcs")
    vpc_id, subnet_id, group_id = _make_network(ctx)
    profile_arn = _make_instance_profile(ctx)
    lt_id = _make_launch_template(ctx, group_id)
    cluster_id = _make_cluster(ctx, pcs, subnet_id, group_id)
    try:
        _active_cluster(ctx, pcs, cluster_id)
        first_name = ctx.unique_name("sim2real-ng").replace("_", "-")[:25]
        second_name = ctx.unique_name("sim2real-ng").replace("_", "-")[:25]
        token = str(uuid.uuid4())
        first = _make_node_group(pcs, cluster_id, subnet_id, lt_id, profile_arn, first_name, token)
        assert re.fullmatch(r"pcs_[a-z0-9]+", first["id"]), f"node group id shape: {first['id']!r}"
        assert re.fullmatch(
            r"arn:aws[a-z-]*:pcs:[a-z0-9-]+:\d{12}:cluster/" + cluster_id + r"/computenodegroup/"
            + first["id"], first["arn"]), f"node group ARN shape: {first['arn']!r}"

        got = _refusal(lambda: _make_node_group(
            pcs, cluster_id, subnet_id, lt_id, profile_arn, first_name, token))
        assert got == ("ConflictException", "A compute node group with the name you specified "
                       "already exists in the provided cluster."), f"token replay answered {got!r}"

        second = _make_node_group(pcs, cluster_id, subnet_id, lt_id, profile_arn, second_name)
        assert re.fullmatch(r"pcs_[a-z0-9]+", second["id"]), f"node group id shape: {second['id']!r}"
        assert second["id"] != first["id"], f"a second name reused the first id {second['id']!r}"
        own = {first["id"]: first_name, second["id"]: second_name}
        for node_group_id in own:
            _active_group(ctx, pcs, cluster_id, node_group_id)

        paged, kwargs = [], {"clusterIdentifier": cluster_id, "maxResults": 1}
        for _ in range(10):
            page = pcs.list_compute_node_groups(**kwargs)
            assert len(page["computeNodeGroups"]) <= 1, (
                f"a page of maxResults=1 held {len(page['computeNodeGroups'])} groups")
            paged.extend(page["computeNodeGroups"])
            if not page.get("nextToken"):
                break
            kwargs["nextToken"] = page["nextToken"]
        else:
            raise AssertionError(f"paging did not end within 10 pages; held {len(paged)} groups")
        paged_ids = [g["id"] for g in paged]
        assert sorted(paged_ids) == sorted(own), f"paged ids {paged_ids!r}, expected {sorted(own)!r}"
        unpaged = pcs.list_compute_node_groups(clusterIdentifier=cluster_id)["computeNodeGroups"]
        assert sorted(g["id"] for g in unpaged) == sorted(own), (
            f"unpaged ids {[g['id'] for g in unpaged]!r}, expected {sorted(own)!r}")
        assert {g["id"]: g["name"] for g in paged} == own, f"paged names {[g['name'] for g in paged]!r}"

        for item in paged:
            full = pcs.get_compute_node_group(
                clusterIdentifier=cluster_id, computeNodeGroupIdentifier=item["id"])["computeNodeGroup"]
            differ = {k: (item.get(k), full.get(k)) for k in _SHARED if item.get(k) != full.get(k)}
            assert not differ, f"list item and GetComputeNodeGroup disagree (list, get): {differ!r}"

        got = _refusal(lambda: pcs.list_compute_node_groups(
            clusterIdentifier=cluster_id, maxResults=1, nextToken=f"{token}-never-issued"))
        assert got == ("ValidationException", "The pagination token you provided is invalid."), (
            f"an unissued token answered {got!r}")
    finally:
        _dismantle(ctx, pcs, cluster_id)
        _await_enis_released(ctx, vpc_id)


def _deadline(ctx, timeout_s: float) -> float:
    """A monotonic deadline at timeout_s, held under the runner's remaining budget when it has one."""
    left = ctx.time_left()
    budget = timeout_s if left is None else max(30.0, min(timeout_s, left - 120.0))
    return time.monotonic() + budget


def _wait_for(ctx, read, done, what: str, timeout_s: float):
    """Read until done(value) holds; a FAILED status or the deadline raises with the last value."""
    end = _deadline(ctx, timeout_s)
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        status = value.get("status", "") if isinstance(value, dict) else ""
        if status.endswith("_FAILED"):
            raise AssertionError(f"{what}: reached {status!r}; errorInfo={value.get('errorInfo')!r}")
        if time.monotonic() > end:
            raise AssertionError(f"{what}: not reached before the deadline; last read {value!r}")
        # Back off from 2 s: provisioning runs for minutes, and a ready target answers at once.
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _gone(read) -> bool:
    try:
        item = read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return item.get("status") == "DELETED"


def _make_network(ctx) -> tuple[str, str, str]:
    """A VPC, one subnet in a zone offering the node type, and a group that admits only itself."""
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-pcsnet")
    spec = lambda kind: [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": label},
                                                        {"Key": "sim2real", "Value": CHECK}]}]
    vpc = ec2.create_vpc(CidrBlock="10.40.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]
    vpc_id = vpc["VpcId"]
    ctx.on_cleanup(_teardown_ec2(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_NODE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_NODE_TYPE!r}; offered in {sorted(offered)!r}"
    first_block = str(next(ipaddress.ip_network(vpc["CidrBlock"]).subnets(new_prefix=24)))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=first_block, AvailabilityZone=zones[0],
                                  TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown_ec2(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                 "InvalidSubnetID.NotFound"))
    group_id = ec2.create_security_group(GroupName=label, Description="sim2real pcs nodes",
                                         VpcId=vpc_id, TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(_teardown_ec2(lambda: ec2.delete_security_group(GroupId=group_id),
                                 "InvalidGroup.NotFound"))
    ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[
        {"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": group_id}]}])
    return vpc_id, subnet_id, group_id


def _await_enis_released(ctx, vpc_id: str) -> None:
    """Wait until the network interfaces a deleted cluster held in the VPC are released."""
    ec2 = ctx.client("ec2")
    _wait_for(ctx, lambda: {"held": ec2.describe_network_interfaces(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["NetworkInterfaces"]},
        lambda v: not v["held"], "cluster network interfaces released", timeout_s=900)


def _teardown_ec2(undo, not_found: str):
    """Delete once ENIs a removed cluster held have drained; raise on anything but not-found."""
    def run_undo() -> None:
        for attempt in range(8):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == not_found:
                    return
                if code != "DependencyViolation" or attempt == 7:
                    raise
            time.sleep(min(30, 2 ** (attempt + 1)))
    return run_undo


def _make_instance_profile(ctx) -> str:
    """An instance profile whose role sits under the /aws-pcs/ path PCS requires."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-pcsnode")[:60]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, Path="/aws-pcs/", AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "pcs:RegisterComputeNodeGroupInstance", "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="register-node", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="register-node"),
                             "NoSuchEntity"))
    arn = iam.create_instance_profile(InstanceProfileName=name, Path="/aws-pcs/",
                                      Tags=[{"Key": "sim2real", "Value": CHECK}])["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=name, RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(r"arn:aws[a-z-]*:iam::\d{12}:instance-profile/aws-pcs/[\w+=,.@-]+", arn), (
        f"instance profile ARN has an unexpected shape: {arn!r}")
    return arn


def _make_launch_template(ctx, group_id: str) -> str:
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    image = ssm.get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64")["Parameter"]["Value"]
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-pcslt"),
        LaunchTemplateData={"ImageId": image, "SecurityGroupIds": [group_id]},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))
    return lt_id


def _make_cluster(ctx, pcs, subnet_id: str, group_id: str) -> str:
    """A SMALL Slurm cluster; its cleanup removes queues, node groups and then the cluster."""
    name = ctx.unique_name("sim2real-pcs").replace("_", "-")[:40]
    cluster = pcs.create_cluster(
        clusterName=name, scheduler={"type": "SLURM", "version": _SLURM},
        size="SMALL", networking={"subnetIds": [subnet_id], "securityGroupIds": [group_id]},
        tags={"sim2real": CHECK},
    )["cluster"]
    cluster_id = cluster["id"]
    ctx.on_cleanup(lambda: _dismantle(ctx, pcs, cluster_id))
    assert re.fullmatch(r"pcs_[a-z0-9]+", cluster_id), f"cluster id has an unexpected shape: {cluster_id!r}"
    return cluster_id


def _active_cluster(ctx, pcs, cluster_id: str) -> None:
    _wait_for(ctx, lambda: pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"],
              lambda c: c["status"] == "ACTIVE", "cluster ACTIVE", timeout_s=1500)


def _dismantle(ctx, pcs, cluster_id: str) -> None:
    """Delete every queue, then every node group, then the cluster, each waited until gone."""
    if _gone(lambda: pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"]):
        return
    for q in pcs.list_queues(clusterIdentifier=cluster_id)["queues"]:
        _delete_and_wait(ctx, lambda qid=q["id"]: pcs.delete_queue(
            clusterIdentifier=cluster_id, queueIdentifier=qid),
            lambda qid=q["id"]: pcs.get_queue(clusterIdentifier=cluster_id, queueIdentifier=qid)["queue"])
    for g in pcs.list_compute_node_groups(clusterIdentifier=cluster_id)["computeNodeGroups"]:
        _delete_and_wait(ctx, lambda gid=g["id"]: pcs.delete_compute_node_group(
            clusterIdentifier=cluster_id, computeNodeGroupIdentifier=gid),
            lambda gid=g["id"]: pcs.get_compute_node_group(
                clusterIdentifier=cluster_id, computeNodeGroupIdentifier=gid)["computeNodeGroup"])
    _delete_and_wait(ctx, lambda: pcs.delete_cluster(clusterIdentifier=cluster_id),
                     lambda: pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"])


def _delete_and_wait(ctx, delete, read) -> None:
    """Delete once the resource has settled out of a transitional status, then wait until gone."""
    _wait_for(ctx, lambda: _settled(read), lambda s: s in ("GONE", "STABLE"),
              "resource settled before delete", timeout_s=900)
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    end = _deadline(ctx, 1200)
    pause = 2.0
    while not _gone(read):
        if time.monotonic() > end:
            raise AssertionError("resource still present at the delete deadline")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _settled(read) -> str:
    try:
        status = read()["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise
    if status == "DELETED":
        return "GONE"
    return "BUSY" if status in ("CREATING", "UPDATING", "DELETING") else "STABLE"


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises unless the code is a not-found."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _make_node_group(pcs, cluster_id, subnet_id, lt_id, profile_arn, name, token=None):
    """Create a zero-capacity node group; returns the create response's computeNodeGroup."""
    kwargs = dict(
        clusterIdentifier=cluster_id, computeNodeGroupName=name, subnetIds=[subnet_id],
        customLaunchTemplate={"id": lt_id, "version": "1"},
        iamInstanceProfileArn=profile_arn,
        scalingConfiguration={"minInstanceCount": 0, "maxInstanceCount": 0},
        instanceConfigs=[{"instanceType": _NODE_TYPE}],
        slurmConfiguration={"scaleDownIdleTimeInSeconds": 600},
        tags={"sim2real": CHECK},
    )
    if token is not None:
        kwargs["clientToken"] = token
    return pcs.create_compute_node_group(**kwargs)["computeNodeGroup"]


def _active_group(ctx, pcs, cluster_id, group_id):
    return _wait_for(ctx, lambda: pcs.get_compute_node_group(
        clusterIdentifier=cluster_id, computeNodeGroupIdentifier=group_id)["computeNodeGroup"],
        lambda g: g["status"] == "ACTIVE", "node group ACTIVE", timeout_s=900)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
