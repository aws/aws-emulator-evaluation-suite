"""two-subnets-for-instance-groups-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "two-subnets-for-instance-groups-rejected"
GROUP = "cluster-network"
SERVICES = ["ec2", "emr"]

NODE = "m5.xlarge"
RELEASE = "emr-7.14.0"
MARK = {"Key": "sim2real", "Value": CHECK}
ENDED = {"TERMINATED", "TERMINATED_WITH_ERRORS"}
SERVICE_EC2_ACTIONS = (
    "Describe*", "RunInstances", "TerminateInstances", "CreateFleet", "CreateTags", "DeleteTags",
    "CreateLaunchTemplate", "CreateLaunchTemplateVersion", "DeleteLaunchTemplate",
    "DeleteLaunchTemplateVersions", "CreateSecurityGroup", "DeleteSecurityGroup",
    "AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress", "RevokeSecurityGroupIngress",
    "RevokeSecurityGroupEgress", "CreateNetworkInterface", "DeleteNetworkInterface",
    "DetachNetworkInterface", "ModifyNetworkInterfaceAttribute", "ModifyInstanceAttribute",
    "DetachVolume", "DeleteVolume",
)


def _gone_ok(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _poll(read, ok, what, budget_s):
    deadline, pause = time.monotonic() + budget_s, 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _within(ctx, want):
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 300))


def _trust(principal):
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": principal}}]})


def _roles(ctx, iam):
    """A node role behind an instance profile, and a service role that may pass only it."""
    node = ctx.unique_name("sim2real-xsvc-emrnode-")[:64]
    svc = ctx.unique_name("sim2real-xsvc-emrsvc-")[:64]
    node_arn = iam.create_role(RoleName=node, AssumeRolePolicyDocument=_trust("ec2.amazonaws.com"),
                               Tags=[MARK])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=node), "NoSuchEntity"))
    iam.put_role_policy(RoleName=node, PolicyName="cluster-node", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "elasticmapreduce:DescribeCluster", "elasticmapreduce:ListBootstrapActions",
            "elasticmapreduce:ListInstanceGroups"]}]}))
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(RoleName=node, PolicyName="cluster-node"),
                            "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=node, Tags=[MARK])
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_instance_profile(InstanceProfileName=node),
                            "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=node, RoleName=node)
    ctx.on_cleanup(_gone_ok(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=node, RoleName=node), "NoSuchEntity"))
    iam.create_role(RoleName=svc, AssumeRolePolicyDocument=_trust("elasticmapreduce.amazonaws.com"),
                    Tags=[MARK])
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=svc), "NoSuchEntity"))
    iam.put_role_policy(RoleName=svc, PolicyName="cluster-service", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": "*",
             "Action": [f"ec2:{a}" for a in SERVICE_EC2_ACTIONS] + [
                 "iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies",
                 "iam:GetInstanceProfile", "iam:ListInstanceProfiles"]},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": node_arn}]}))
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(RoleName=svc, PolicyName="cluster-service"),
                            "NoSuchEntity"))
    return svc, node


def _drop_vpc(ec2, vpc_id):
    """Remove the endpoint, the groups the cluster used (rules first), subnets, then the VPC."""
    where = [{"Name": "vpc-id", "Values": [vpc_id]}]
    pause = 2.0
    for attempt in range(10):
        try:
            live = [e["VpcEndpointId"] for e in ec2.describe_vpc_endpoints(Filters=where)["VpcEndpoints"]
                    if e["State"].lower() not in ("deleting", "deleted")]
            if live:
                ec2.delete_vpc_endpoints(VpcEndpointIds=live)
            groups = [g for g in ec2.describe_security_groups(Filters=where)["SecurityGroups"]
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
            for s in ec2.describe_subnets(Filters=where)["Subnets"]:
                ec2.delete_subnet(SubnetId=s["SubnetId"])
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 45.0)


def _network(ctx, ec2):
    """A VPC with two internet-less subnets in two zones; S3 is reached through a gateway endpoint."""
    offered = set()
    for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
            LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": [NODE]}]):
        offered |= {o["Location"] for o in page["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert len(zones) >= 2, f"fewer than two available zones offer {NODE}: {zones!r}"
    spec = lambda kind: [{"ResourceType": kind, "Tags": [MARK]}]  # noqa: E731
    vpc_id = ec2.create_vpc(CidrBlock="10.75.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_vpc(ec2, vpc_id))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    subnets = [ec2.create_subnet(VpcId=vpc_id, CidrBlock=f"10.75.{n}.0/24", AvailabilityZone=zone,
                                 TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
               for n, zone in ((16, zones[0]), (17, zones[1]))]
    tables = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["RouteTables"]
    ec2.create_vpc_endpoint(VpcId=vpc_id, VpcEndpointType="Gateway",
                            ServiceName=f"com.amazonaws.{ctx.region}.s3",
                            RouteTableIds=[t["RouteTableId"] for t in tables],
                            TagSpecifications=spec("vpc-endpoint"))
    return subnets


def _launch(ctx, emr, name, instances, svc, node):
    """RunJobFlow for a one-node cluster; retried only while new roles reach EMR."""
    pause = 2.0
    for attempt in range(10):
        try:
            return emr.run_job_flow(
                Name=name, ReleaseLabel=RELEASE, ServiceRole=svc, JobFlowRole=node,
                VisibleToAllUsers=True, Tags=[MARK], Instances=instances)["JobFlowId"]
        except ClientError as exc:
            err = exc.response["Error"]
            text = err.get("Message", "").lower().replace(" ", "")
            settling = err["Code"] in ("ValidationException", "AccessDeniedException") and (
                "role" in text or "instanceprofile" in text)
            if not settling or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError("RunJobFlow never accepted the new roles")


def _end_cluster(emr, cluster_id):
    """Terminate the cluster and wait for a terminal state, so its roles and VPC outlive it."""
    emr.terminate_job_flows(JobFlowIds=[cluster_id])
    _poll(lambda: emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"],
          lambda s: s in ENDED, "cluster termination", 900)


def _nodes(ec2, cluster_id):
    found = []
    for page in ec2.get_paginator("describe_instances").paginate(Filters=[
            {"Name": "tag:aws:elasticmapreduce:job-flow-id", "Values": [cluster_id]}]):
        for r in page["Reservations"]:
            found += [(i["InstanceId"], i["State"]["Name"], i.get("SubnetId")) for i in r["Instances"]]
    return found


def _clusters_named(emr, name):
    found = []
    for page in emr.get_paginator("list_clusters").paginate():
        found += [c["Id"] for c in page["Clusters"] if c["Name"] == name]
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A cluster given two candidate subnets launches its instance fleet node into one of them,
    and the same two subnets are refused for uniform instance groups.

    Reference: https://docs.aws.amazon.com/emr/latest/APIReference/API_JobFlowInstancesConfig.html
    """
    ec2 = ctx.client("ec2")
    emr = ctx.client("emr")
    iam = ctx.client("iam")

    svc, node = _roles(ctx, iam)
    subnets = _network(ctx, ec2)
    base = ctx.unique_name("sim2real-xsvc-emr-subnets-")

    fleet_name = f"{base}-fleet"
    fleet_id = _launch(ctx, emr, fleet_name, {
        "Ec2SubnetIds": subnets, "KeepJobFlowAliveWhenNoSteps": True, "TerminationProtected": False,
        "InstanceFleets": [{"Name": "primary", "InstanceFleetType": "MASTER",
                            "TargetOnDemandCapacity": 1,
                            "InstanceTypeConfigs": [{"InstanceType": NODE}]}]}, svc, node)
    ctx.on_cleanup(lambda: _end_cluster(emr, fleet_id))
    placed = _poll(lambda: _nodes(ec2, fleet_id), bool, "the fleet's instance at EC2", _within(ctx, 900))
    assert len(placed) == 1 and placed[0][2] in subnets, (
        f"the fleet's instances {placed!r} are not one node in the offered subnets")
    chosen = _poll(lambda: emr.describe_cluster(ClusterId=fleet_id)["Cluster"]["Ec2InstanceAttributes"],
                   lambda attrs: attrs.get("Ec2SubnetId"), "DescribeCluster naming the chosen subnet",
                   _within(ctx, 600))
    assert chosen.get("Ec2SubnetId") == placed[0][2], (
        f"DescribeCluster names subnet {chosen.get('Ec2SubnetId')!r}; the node sits in {placed[0][2]!r}")
    assert sorted(chosen.get("RequestedEc2SubnetIds", [])) == sorted(subnets), (
        f"requested subnets read back as {chosen.get('RequestedEc2SubnetIds')!r}")

    groups_name = f"{base}-groups"
    code, message = _refusal(lambda: _launch(ctx, emr, groups_name, {
        "Ec2SubnetIds": subnets, "KeepJobFlowAliveWhenNoSteps": True, "TerminationProtected": False,
        "InstanceGroups": [{"Name": "primary", "InstanceRole": "MASTER", "InstanceType": NODE,
                            "InstanceCount": 1}]}, svc, node))
    stray = _clusters_named(emr, groups_name)
    for cluster_id in stray:
        ctx.on_cleanup(lambda c=cluster_id: _end_cluster(emr, c))
    assert code == "ValidationException", f"two subnets for instance groups gave {code!r}: {message!r}"
    # The message names the uniform-cluster members by their RunJobFlow parameter stems.
    stems = " and ".join(m[: -len("InstanceType")].lower()
                         for m in ("MasterInstanceType", "SlaveInstanceType"))
    assert message == (
        "Only one subnet may be specified for clusters configured with instance groups or instance "
        f"count, {stems} instance type. Revise the configuration and resubmit."
    ), f"two subnets for instance groups said {message!r}"
    assert stray == [], f"the refused request still created {len(stray)} cluster(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
