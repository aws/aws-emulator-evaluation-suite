"""list-instances-state-filter-outside-enum-rejected-on-live-cluster."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-instances-state-filter-outside-enum-rejected-on-live-cluster"
GROUP = "instances"
SERVICES = ["emr"]

LEGAL_STATES = ["AWAITING_FULFILLMENT", "PROVISIONING", "BOOTSTRAPPING", "RUNNING", "TERMINATED"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On a live cluster, ListInstances refuses an InstanceStates value outside its enum, and the
    same value in lower case, while the five legal states list the cluster's own primary node.
    """
    emr = ctx.client("emr")
    clock: dict = {}
    cluster_id = _cluster(ctx, clock)

    groups = emr.list_instance_groups(ClusterId=cluster_id)["InstanceGroups"]
    primary = [g["Id"] for g in groups if g["InstanceGroupType"] == "MASTER"]
    assert len(primary) == 1, f"expected one primary instance group, got {groups!r}"
    assert re.fullmatch(r"ig-[0-9A-Z]+", primary[0]), f"instance group id form: {primary[0]!r}"
    listed = _listed(ctx, emr, cluster_id)
    assert len(listed) == 1 and listed[0]["InstanceGroupId"] == primary[0], (
        f"the five legal states should list the one primary node of {primary[0]!r}: {listed!r}"
    )
    assert listed[0]["Status"]["State"] in LEGAL_STATES, f"node state outside the filter: {listed!r}"
    node_id = listed[0]["Id"]
    assert re.fullmatch(r"ci-[0-9A-Z]+", node_id), f"instance id form: {node_id!r}"

    for bad in ("STOPPED", "running"):
        got = _refusal(lambda: emr.list_instances(ClusterId=cluster_id, InstanceStates=[bad]))
        expected = ("InvalidRequestException", f"Instance states [{bad}] are not valid.")
        assert got == expected, f"InstanceStates [{bad!r}]: expected {expected!r}, got {got!r}"

    again = emr.list_instances(ClusterId=cluster_id, InstanceStates=LEGAL_STATES)["Instances"]
    assert [i["Id"] for i in again] == [node_id], (
        f"after the refusals the legal filter should still list only {node_id!r}: {again!r}"
    )


def _listed(ctx, emr, cluster_id: str) -> list:
    """ListInstances under the five legal states, polled until the primary node is listed."""
    left = ctx.time_left()
    stop = time.monotonic() + (min(600.0, left - 120.0) if left is not None else 600.0)
    pause = 1.0
    while True:
        found = emr.list_instances(ClusterId=cluster_id, InstanceStates=LEGAL_STATES)["Instances"]
        if found or time.monotonic() >= stop:
            return found
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


# ===== helpers =====

RELEASE = "emr-6.15.0"
NODE_TYPE = "m5.xlarge"
DONE_STATES = ("TERMINATED", "TERMINATED_WITH_ERRORS")
TEARDOWN_S = 840.0

_SERVICE_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                   "Principal": {"Service": "elasticmapreduce.amazonaws.com"}}],
})
_NODE_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                   "Principal": {"Service": "ec2.amazonaws.com"}}],
})
_SERVICE_ACTIONS = [
    "ec2:AuthorizeSecurityGroupEgress", "ec2:AuthorizeSecurityGroupIngress",
    "ec2:CreateLaunchTemplate", "ec2:CreateFleet", "ec2:CreateNetworkInterface",
    "ec2:CreateSecurityGroup", "ec2:CreateTags", "ec2:DeleteLaunchTemplate",
    "ec2:DeleteNetworkInterface", "ec2:DeleteSecurityGroup", "ec2:DeleteTags",
    "ec2:DeleteVolume", "ec2:DetachNetworkInterface", "ec2:DetachVolume",
    "ec2:Describe*", "ec2:ModifyImageAttribute", "ec2:ModifyInstanceAttribute",
    "ec2:RevokeSecurityGroupEgress", "ec2:RevokeSecurityGroupIngress",
    "ec2:RunInstances", "ec2:TerminateInstances",
    "iam:GetRole", "iam:GetRolePolicy", "iam:ListInstanceProfiles", "iam:ListRolePolicies",
]
_NODE_ACTIONS = [
    "elasticmapreduce:DescribeCluster", "elasticmapreduce:ListBootstrapActions",
    "elasticmapreduce:ListInstanceGroups", "elasticmapreduce:ListInstances",
    "ec2:DescribeInstances", "ec2:DescribeTags",
]
_TAGS = [{"Key": "sim2real", "Value": "emr-cluster"}]


def _err(exc) -> tuple[str, str]:
    error = exc.response["Error"]
    return error.get("Code", ""), error.get("Message", "")


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an acceptance raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return _err(exc)
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _deadline(clock: dict) -> float:
    """One shared instant every teardown of this run stops retrying at."""
    return clock.setdefault("t", time.monotonic() + TEARDOWN_S)


def _until_free(clock: dict, undo, gone: str) -> None:
    """Run ``undo`` until it succeeds or answers ``gone``; DependencyViolation waits, all else raises."""
    pause = 2.0
    while True:
        try:
            undo()
            return
        except ClientError as exc:
            code = _err(exc)[0]
            if code == gone:
                return
            if code != "DependencyViolation" or time.monotonic() >= _deadline(clock):
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _iam_undo(undo) -> None:
    """An IAM delete: NoSuchEntity means gone; DeleteConflict is retried a bounded number of times."""
    for attempt in range(8):
        try:
            undo()
            return
        except ClientError as exc:
            code = _err(exc)[0]
            if code == "NoSuchEntity":
                return
            if code != "DeleteConflict" or attempt == 7:
                raise
        time.sleep(5.0 * (attempt + 1))


def _roles(ctx) -> tuple[str, str]:
    """A service role and an instance profile, each with an inline policy; (role name, profile name)."""
    iam = ctx.client("iam")
    node = ctx.unique_name("sim2real-behav-emr-node-")
    iam.create_role(RoleName=node, AssumeRolePolicyDocument=_NODE_TRUST, Tags=_TAGS)
    ctx.on_cleanup(lambda: _iam_undo(lambda: iam.delete_role(RoleName=node)))
    iam.put_role_policy(RoleName=node, PolicyName="node", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _NODE_ACTIONS, "Resource": "*"}],
    }))
    ctx.on_cleanup(lambda: _iam_undo(lambda: iam.delete_role_policy(RoleName=node, PolicyName="node")))
    iam.create_instance_profile(InstanceProfileName=node)
    ctx.on_cleanup(lambda: _iam_undo(lambda: iam.delete_instance_profile(InstanceProfileName=node)))
    iam.add_role_to_instance_profile(InstanceProfileName=node, RoleName=node)
    ctx.on_cleanup(lambda: _iam_undo(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=node, RoleName=node)))
    node_arn = iam.get_role(RoleName=node)["Role"]["Arn"]

    service = ctx.unique_name("sim2real-behav-emr-svc-")
    iam.create_role(RoleName=service, AssumeRolePolicyDocument=_SERVICE_TRUST, Tags=_TAGS)
    ctx.on_cleanup(lambda: _iam_undo(lambda: iam.delete_role(RoleName=service)))
    iam.put_role_policy(RoleName=service, PolicyName="service", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": _SERVICE_ACTIONS, "Resource": "*"},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": node_arn},
        ],
    }))
    ctx.on_cleanup(lambda: _iam_undo(
        lambda: iam.delete_role_policy(RoleName=service, PolicyName="service")))
    return service, node


def _drop_service_groups(ctx, clock: dict, vpc_id: str) -> None:
    """Delete the security groups the service made in the VPC, revoking their cross-references first."""
    ec2 = ctx.client("ec2")
    pause = 2.0
    while True:
        groups = ec2.describe_security_groups(Filters=[
            {"Name": "vpc-id", "Values": [vpc_id]},
            {"Name": "group-name", "Values": ["ElasticMapReduce-*"]},
        ])["SecurityGroups"]
        if not groups:
            return
        for group in groups:
            for key, revoke in (("IpPermissions", ec2.revoke_security_group_ingress),
                                ("IpPermissionsEgress", ec2.revoke_security_group_egress)):
                linked = [p for p in group.get(key, []) if p.get("UserIdGroupPairs")]
                if linked:
                    try:
                        revoke(GroupId=group["GroupId"], IpPermissions=linked)
                    except ClientError as exc:
                        if _err(exc)[0] not in ("InvalidGroup.NotFound", "InvalidPermission.NotFound"):
                            raise
        held = False
        for group in groups:
            try:
                ec2.delete_security_group(GroupId=group["GroupId"])
            except ClientError as exc:
                code = _err(exc)[0]
                if code == "InvalidGroup.NotFound":
                    continue
                if code != "DependencyViolation" or time.monotonic() >= _deadline(clock):
                    raise
                held = True
        if not held:
            return
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _network(ctx, clock: dict) -> str:
    """A subnet with no internet route in a VPC of the check's own, with an S3 gateway endpoint."""
    ec2 = ctx.client("ec2")
    zones = sorted(o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [NODE_TYPE]}],
    )["InstanceTypeOfferings"])
    assert zones, f"no availability zone of {ctx.region} offers {NODE_TYPE}"
    vpc = ec2.create_vpc(CidrBlock="10.64.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _TAGS}])["Vpc"]
    vpc_id = vpc["VpcId"]
    ctx.on_cleanup(lambda: _until_free(clock, lambda: ec2.delete_vpc(VpcId=vpc_id),
                                       "InvalidVpcID.NotFound"))
    ctx.on_cleanup(lambda: _drop_service_groups(ctx, clock, vpc_id))
    block = vpc["CidrBlock"].rsplit(".", 2)[0] + ".8.0/24"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=block, AvailabilityZone=zones[0],
                                  TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAGS}],
                                  )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _until_free(clock, lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                       "InvalidSubnetID.NotFound"))
    tables = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["RouteTables"]
    endpoint_id = ec2.create_vpc_endpoint(
        VpcId=vpc_id, VpcEndpointType="Gateway",
        ServiceName=f"com.amazonaws.{ctx.region}.s3",
        RouteTableIds=[t["RouteTableId"] for t in tables],
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": _TAGS}],
    )["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(lambda: _drop_endpoint(ctx, clock, endpoint_id))
    return subnet_id


def _drop_endpoint(ctx, clock: dict, endpoint_id: str) -> None:
    """Delete the gateway endpoint and wait until it reads deleted or is gone."""
    ec2 = ctx.client("ec2")
    answer = ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    failed = [u for u in answer.get("Unsuccessful", [])
              if u.get("Error", {}).get("Code") != "InvalidVpcEndpoint.NotFound"]
    assert not failed, f"the endpoint delete was refused: {failed!r}"
    pause = 1.0
    while time.monotonic() < _deadline(clock):
        try:
            found = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
        except ClientError as exc:
            if _err(exc)[0] == "InvalidVpcEndpointId.NotFound":
                return
            raise
        if not found or found[0]["State"].lower() == "deleted":
            return
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    raise AssertionError(f"the gateway endpoint did not finish deleting: {found!r}")


def _state(emr, cluster_id: str) -> str:
    return emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"]


def _end_cluster(emr, clock: dict, cluster_id: str) -> None:
    """Terminate the cluster and poll until it reports a terminated state."""
    if _state(emr, cluster_id) not in DONE_STATES:
        emr.terminate_job_flows(JobFlowIds=[cluster_id])
    pause = 2.0
    while _state(emr, cluster_id) not in DONE_STATES:
        if time.monotonic() >= _deadline(clock):
            raise AssertionError(f"cluster still {_state(emr, cluster_id)!r} at the teardown deadline")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _cluster(ctx, clock: dict) -> str:
    """A one-node instance-group cluster of the check's own; its terminate is registered at once."""
    emr = ctx.client("emr")
    subnet_id = _network(ctx, clock)
    service, profile = _roles(ctx)
    request = {
        "Name": ctx.unique_name("sim2real-behav-emr-"),
        "ReleaseLabel": RELEASE,
        "Applications": [{"Name": "Hadoop"}],
        "Instances": {
            "InstanceGroups": [{"Name": "primary", "InstanceRole": "MASTER",
                                "InstanceType": NODE_TYPE, "InstanceCount": 1}],
            "Ec2SubnetId": subnet_id,
            "KeepJobFlowAliveWhenNoSteps": True,
            "TerminationProtected": False,
        },
        "ServiceRole": service,
        "JobFlowRole": profile,
        "VisibleToAllUsers": True,
        "Tags": _TAGS,
        "AutoTerminationPolicy": {"IdleTimeout": 600},
    }
    for attempt in range(10):
        try:
            cluster_id = emr.run_job_flow(**request)["JobFlowId"]
            break
        except ClientError as exc:
            # A role or profile created moments ago may not be visible to the service yet.
            code, message = _err(exc)
            if code != "ValidationException" or attempt == 9 or not (
                    "role" in message.lower() or "instanceprofile" in message.lower()):
                raise
            time.sleep(min(4.0 * 1.6 ** attempt, 30.0))
    ctx.on_cleanup(lambda: _end_cluster(emr, clock, cluster_id))
    assert re.fullmatch(r"j-[0-9A-Z]{8,32}", cluster_id), f"cluster id has an unexpected form: {cluster_id!r}"
    return cluster_id


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
