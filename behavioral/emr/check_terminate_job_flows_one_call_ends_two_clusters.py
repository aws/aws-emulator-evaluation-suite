"""terminate-job-flows-one-call-ends-two-clusters."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "terminate-job-flows-one-call-ends-two-clusters"
GROUP = "cluster-lifecycle"
SERVICES = ["emr"]

RELEASE = "emr-7.1.0"
NODE_TYPE = "m5.xlarge"
VPC_CIDR = "10.42.0.0/16"
SUBNET_CIDR = "10.42.8.0/24"
LABEL = [{"Key": "sim2real", "Value": CHECK}]
ENDED = ("TERMINATED", "TERMINATED_WITH_ERRORS")

_SERVICE_ACTIONS = [
    "ec2:AuthorizeSecurityGroupEgress", "ec2:AuthorizeSecurityGroupIngress",
    "ec2:CancelSpotInstanceRequests", "ec2:CreateFleet", "ec2:CreateLaunchTemplate",
    "ec2:CreateNetworkInterface", "ec2:CreateSecurityGroup", "ec2:CreateTags",
    "ec2:DeleteLaunchTemplate", "ec2:DeleteNetworkInterface", "ec2:DeleteSecurityGroup",
    "ec2:DeleteTags", "ec2:Describe*", "ec2:DetachNetworkInterface", "ec2:ModifyImageAttribute",
    "ec2:ModifyInstanceAttribute", "ec2:RequestSpotInstances", "ec2:RevokeSecurityGroupEgress",
    "ec2:RevokeSecurityGroupIngress", "ec2:RunInstances", "ec2:TerminateInstances",
    "ec2:DeleteVolume", "ec2:DetachVolume", "iam:GetRole", "iam:GetRolePolicy",
    "iam:ListInstanceProfiles", "iam:ListRolePolicies", "s3:Get*", "s3:List*",
    "cloudwatch:PutMetricAlarm", "cloudwatch:DescribeAlarms", "cloudwatch:DeleteAlarms",
]
_NODE_ACTIONS = [
    "ec2:Describe*", "elasticmapreduce:Describe*", "elasticmapreduce:List*",
    "cloudwatch:PutMetricData", "s3:Get*", "s3:List*",
]


def _trust(principal):
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]})


def _gone(fn, *codes):
    """Run a delete; only the resource's own not-found codes count as already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _iam_delete(fn, ctx):
    """An IAM delete that waits out DeleteConflict while EMR still releases the role."""
    for attempt in range(8):
        try:
            _gone(fn, "NoSuchEntity")
            return
        except ClientError as exc:
            left = ctx.time_left()
            if exc.response["Error"]["Code"] != "DeleteConflict" or attempt == 7 or (
                    left is not None and left < 30):
                raise
            time.sleep(min(2 * 2 ** attempt, 30))


def _make_roles(ctx):
    """The service role and the node instance profile, each with an inline policy of its own."""
    iam = ctx.client("iam")
    service = ctx.unique_name("sim2real-emrsvc")[:64]
    node = ctx.unique_name("sim2real-emrnode")[:64]
    iam.create_role(RoleName=service, AssumeRolePolicyDocument=_trust("elasticmapreduce.amazonaws.com"),
                    Tags=LABEL)
    ctx.on_cleanup(lambda: _iam_delete(lambda: iam.delete_role(RoleName=service), ctx))
    iam.create_role(RoleName=node, AssumeRolePolicyDocument=_trust("ec2.amazonaws.com"), Tags=LABEL)
    ctx.on_cleanup(lambda: _iam_delete(lambda: iam.delete_role(RoleName=node), ctx))
    node_arn = f"arn:aws:iam::{ctx.account}:role/{node}"
    iam.put_role_policy(RoleName=service, PolicyName="cluster", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": _SERVICE_ACTIONS, "Resource": "*"},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": node_arn}]}))
    ctx.on_cleanup(lambda: _iam_delete(
        lambda: iam.delete_role_policy(RoleName=service, PolicyName="cluster"), ctx))
    iam.put_role_policy(RoleName=node, PolicyName="node", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _NODE_ACTIONS, "Resource": "*"}]}))
    ctx.on_cleanup(lambda: _iam_delete(
        lambda: iam.delete_role_policy(RoleName=node, PolicyName="node"), ctx))
    iam.create_instance_profile(InstanceProfileName=node, Tags=LABEL)
    ctx.on_cleanup(lambda: _iam_delete(
        lambda: iam.delete_instance_profile(InstanceProfileName=node), ctx))
    iam.add_role_to_instance_profile(InstanceProfileName=node, RoleName=node)
    ctx.on_cleanup(lambda: _iam_delete(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=node, RoleName=node), ctx))
    return service, node


def _make_network(ctx, clusters):
    """A VPC with one private subnet that reaches S3 through a gateway endpoint.

    Its teardown waits for every cluster in ``clusters`` to end before it removes what EMR added.
    """
    ec2 = ctx.client("ec2")
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [NODE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {NODE_TYPE}; offered {sorted(offered)!r}"
    spec = lambda kind: [{"ResourceType": kind, "Tags": LABEL}]  # noqa: E731
    vpc = ec2.create_vpc(CidrBlock=VPC_CIDR, TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_network(ctx, vpc, clusters))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=SUBNET_CIDR, AvailabilityZone=zones[0],
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    main_table = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc]},
        {"Name": "association.main", "Values": ["true"]}])["RouteTables"][0]["RouteTableId"]
    ec2.create_vpc_endpoint(VpcId=vpc, VpcEndpointType="Gateway", RouteTableIds=[main_table],
                            ServiceName=f"com.amazonaws.{ctx.region}.s3",
                            TagSpecifications=spec("vpc-endpoint"))
    return subnet


def _cluster_state(emr, cluster_id):
    return emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"]


def _drop_network(ctx, vpc, clusters):
    """Delete the VPC once its clusters ended, with the groups EMR made in it."""
    ec2 = ctx.client("ec2")
    emr = ctx.client("emr")
    in_vpc = [{"Name": "vpc-id", "Values": [vpc]}]
    deadline = time.monotonic() + 900
    pause = 2.0
    while True:
        try:
            pending = [c for c in clusters if _cluster_state(emr, c) not in ENDED]
            if not pending:
                live = [e["VpcEndpointId"] for e in ec2.describe_vpc_endpoints(
                    Filters=in_vpc)["VpcEndpoints"] if e["State"].lower() not in ("deleted", "deleting")]
                if live:
                    ec2.delete_vpc_endpoints(VpcEndpointIds=live)
                for n in ec2.describe_network_interfaces(Filters=in_vpc)["NetworkInterfaces"]:
                    if n["Status"] == "available":
                        _gone(lambda nid=n["NetworkInterfaceId"]: ec2.delete_network_interface(
                            NetworkInterfaceId=nid), "InvalidNetworkInterfaceID.NotFound")
                groups = [g for g in ec2.describe_security_groups(Filters=in_vpc)["SecurityGroups"]
                          if g["GroupName"] != "default"]
                for g in groups:
                    if g["IpPermissions"]:
                        ec2.revoke_security_group_ingress(GroupId=g["GroupId"],
                                                          IpPermissions=g["IpPermissions"])
                    if g["IpPermissionsEgress"]:
                        ec2.revoke_security_group_egress(GroupId=g["GroupId"],
                                                         IpPermissions=g["IpPermissionsEgress"])
                for g in groups:
                    ec2.delete_security_group(GroupId=g["GroupId"])
                for s in ec2.describe_subnets(Filters=in_vpc)["Subnets"]:
                    ec2.delete_subnet(SubnetId=s["SubnetId"])
                ec2.delete_vpc(VpcId=vpc)
                return
            waiting = f"clusters still running: {pending!r}"
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code not in ("DependencyViolation", "InvalidGroup.NotFound"):
                raise
            waiting = code
        if time.monotonic() > deadline:
            raise AssertionError(f"VPC teardown did not finish: {waiting}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _stop_cluster(emr, cluster_id, ctx):
    """Terminate a cluster and wait until it has ended, so its roles and network outlive it."""
    emr.terminate_job_flows(JobFlowIds=[cluster_id])
    _await_end(emr, cluster_id, ctx)


def _await_end(emr, cluster_id, ctx):
    left = ctx.time_left()
    deadline = time.monotonic() + (1200 if left is None else max(60.0, min(1200, left - 30)))
    pause = 2.0
    while True:
        state = _cluster_state(emr, cluster_id)
        if state in ENDED:
            return state
        assert time.monotonic() < deadline, f"cluster still {state!r} at the deadline"
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _launch(ctx, emr, name, subnet, service, node, clusters):
    """RunJobFlow for a one-node cluster that stays up; retries while IAM propagates the profile."""
    for attempt in range(10):
        try:
            cluster_id = emr.run_job_flow(
                Name=name, ReleaseLabel=RELEASE, ServiceRole=service, JobFlowRole=node,
                Applications=[{"Name": "Hadoop"}], VisibleToAllUsers=True, Tags=LABEL,
                Instances={"InstanceGroups": [{"InstanceRole": "MASTER", "InstanceCount": 1,
                                               "InstanceType": NODE_TYPE, "Market": "ON_DEMAND"}],
                           "Ec2SubnetId": subnet, "KeepJobFlowAliveWhenNoSteps": True,
                           "TerminationProtected": False})["JobFlowId"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            words = err.get("Message", "").lower().replace(" ", "")
            settling = (err["Code"] == "ValidationException" and "invalidinstanceprofile" in words) or (
                err["Code"] == "AccessDeniedException" and "authorizeinstanceprofile" in words)
            if not settling or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 30))
    clusters.append(cluster_id)
    ctx.on_cleanup(lambda cid=cluster_id: _stop_cluster(emr, cid, ctx))
    assert re.fullmatch(r"j-[A-Z0-9]{8,}", cluster_id), (
        f"RunJobFlow must return a j- cluster id, got one of length {len(cluster_id)}")
    return cluster_id


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """One TerminateJobFlows call naming two WAITING clusters ends both: each reaches TERMINATED with
    a USER_REQUEST reason, and ListClusters in the TERMINATED state lists both ids.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/UsingEMR_TerminateJobFlow.html
    """
    emr = ctx.client("emr")
    clusters: list[str] = []
    subnet = _make_network(ctx, clusters)
    service, node = _make_roles(ctx)
    first = _launch(ctx, emr, ctx.unique_name("sim2real-pair-a"), subnet, service, node, clusters)
    second = _launch(ctx, emr, ctx.unique_name("sim2real-pair-b"), subnet, service, node, clusters)
    assert first != second, f"two RunJobFlow calls returned one id: {first!r}"

    left = ctx.time_left()
    deadline = time.monotonic() + (1200 if left is None else max(60.0, min(1200, left - 400)))
    pause = 2.0
    while True:
        before = {c: _cluster_state(emr, c) for c in (first, second)}
        if all(s == "WAITING" for s in before.values()):
            break
        assert not any(s in ENDED for s in before.values()), f"a cluster ended early: {before!r}"
        assert time.monotonic() < deadline, f"both clusters not WAITING by the deadline: {before!r}"
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)

    emr.terminate_job_flows(JobFlowIds=[first, second])
    ended = {c: _await_end(emr, c, ctx) for c in (first, second)}
    assert ended == {first: "TERMINATED", second: "TERMINATED"}, (
        f"both clusters named in one call must end TERMINATED, got {ended!r}")
    for c in (first, second):
        reason = emr.describe_cluster(ClusterId=c)["Cluster"]["Status"]["StateChangeReason"]
        assert reason.get("Code") == "USER_REQUEST", (
            f"a cluster ended by TerminateJobFlows must carry USER_REQUEST, got {reason!r}")

    listed = set()
    for page in emr.get_paginator("list_clusters").paginate(ClusterStates=["TERMINATED"]):
        listed.update(c["Id"] for c in page["Clusters"] if c["Id"] in (first, second))
    assert listed == {first, second}, (
        f"ListClusters(TERMINATED) must list both terminated clusters, found {len(listed)} of 2")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
