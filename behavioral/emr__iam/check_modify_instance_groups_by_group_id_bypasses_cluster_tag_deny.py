"""modify-instance-groups-by-group-id-bypasses-cluster-tag-deny."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-instance-groups-by-group-id-bypasses-cluster-tag-deny"
GROUP = "resource-scoped-authorization"
SERVICES = ["emr", "iam"]

_NODE_TYPE = "m5.xlarge"
_RELEASE = "emr-6.15.0"
_LABEL = {"Key": "sim2real", "Value": "emr-igdeny-tag"}
_VPC_CIDR = "10.41.0.0/16"
_SUBNET_CIDR = "10.41.1.0/24"
_DONE = {"TERMINATED", "TERMINATED_WITH_ERRORS"}
#: RunJobFlow's answers while a new role or instance profile is not yet visible to EMR.
_LAUNCH_PROPAGATING = frozenset({"ValidationException", "AccessDeniedException"})
#: The refusal a just-written IAM policy or trust answers with until it propagates.
_PROPAGATING = frozenset({"AccessDenied", "AccessDeniedException"})
_SESSION = "tagged-group-resizer"
_GUARD_KEY = "sim2real-department"
_GUARD_VALUE = "restricted"


def _gone(undo, *missing):
    """A teardown calling undo(); only the resource's own not-found codes count as already gone."""
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return call


def _until(probe, ok, *, budget_s, what):
    """Read probe() until ok(value), backing off from 2 s to 30 s; raises when budget_s runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = probe()
        if ok(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f} s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _refusal(fn):
    """(code, message) of the ClientError fn raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, AWS accepted it: {answer!r}")


def _trust(principal):
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]})


def _new_role(ctx, iam, prefix, principal, policy):
    """A tagged role holding one inline policy; both deletes are registered here."""
    name = ctx.unique_name(prefix)[:64]
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(principal),
                          Tags=[_LABEL])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                         "NoSuchEntity"))
    return name, arn


def _cluster_roles(ctx, iam):
    """The node role with its instance profile and the EMR service role that may pass it."""
    node, node_arn = _new_role(ctx, iam, "sim2real-xsvc-igtag-node-", {"Service": "ec2.amazonaws.com"}, {
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "elasticmapreduce:DescribeCluster", "elasticmapreduce:ListInstanceGroups",
            "elasticmapreduce:ListBootstrapActions"]}]})
    iam.create_instance_profile(InstanceProfileName=node, Tags=[_LABEL])
    ctx.on_cleanup(_gone(lambda: iam.delete_instance_profile(InstanceProfileName=node),
                         "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=node, RoleName=node)
    ctx.on_cleanup(_gone(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=node, RoleName=node), "NoSuchEntity"))
    ec2_actions = [f"ec2:{a}" for a in (
        "Describe*", "RunInstances", "TerminateInstances", "CreateTags", "DeleteTags",
        "CreateSecurityGroup", "DeleteSecurityGroup", "AuthorizeSecurityGroupIngress",
        "AuthorizeSecurityGroupEgress", "RevokeSecurityGroupIngress", "RevokeSecurityGroupEgress",
        "CreateNetworkInterface", "DeleteNetworkInterface", "DetachNetworkInterface",
        "ModifyInstanceAttribute", "CreateLaunchTemplate", "CreateLaunchTemplateVersion",
        "DeleteLaunchTemplate", "DeleteLaunchTemplateVersions", "CreateFleet", "DetachVolume",
        "DeleteVolume")]
    service, _ = _new_role(ctx, iam, "sim2real-xsvc-igtag-svc-",
                           {"Service": "elasticmapreduce.amazonaws.com"}, {
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": "*", "Action": ec2_actions + [
                "iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies",
                "iam:GetInstanceProfile", "iam:ListInstanceProfiles"]},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": node_arn}]})
    return service, node


def _private_subnet(ctx, ec2):
    """A subnet with no internet route whose only way out is an S3 gateway endpoint."""
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_NODE_TYPE]}])["InstanceTypeOfferings"]}
    usable = [z for z in zones if z in offered]
    assert usable, f"no available zone offers {_NODE_TYPE}; zones {zones!r}"
    label = [{"Key": _LABEL["Key"], "Value": _LABEL["Value"]}]
    vpc = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": label}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_vpc(ec2, vpc))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=_SUBNET_CIDR, AvailabilityZone=usable[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": label}]
                               )["Subnet"]["SubnetId"]
    main_table = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc]},
        {"Name": "association.main", "Values": ["true"]}])["RouteTables"][0]["RouteTableId"]
    ec2.create_vpc_endpoint(VpcId=vpc, VpcEndpointType="Gateway", RouteTableIds=[main_table],
                            ServiceName=f"com.amazonaws.{ctx.region}.s3",
                            TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": label}])
    return subnet


def _drop_vpc(ec2, vpc):
    """Delete the VPC's endpoints, the groups EMR made in it (which cite each other), then the VPC."""
    where = [{"Name": "vpc-id", "Values": [vpc]}]
    retry = {"DependencyViolation", "InvalidNetworkInterfaceID.NotFound"}
    deadline = time.monotonic() + 600
    pause = 2.0
    while True:
        try:
            live = [e["VpcEndpointId"] for e in ec2.describe_vpc_endpoints(Filters=where)["VpcEndpoints"]
                    if e["State"].lower() not in ("deleted", "deleting")]
            if live:
                ec2.delete_vpc_endpoints(VpcEndpointIds=live)
            for nic in ec2.describe_network_interfaces(Filters=where)["NetworkInterfaces"]:
                if nic["Status"] == "available":
                    ec2.delete_network_interface(NetworkInterfaceId=nic["NetworkInterfaceId"])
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
            ec2.delete_vpc(VpcId=vpc)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code not in retry or time.monotonic() >= deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _terminate(emr, cluster_id):
    """Terminate the cluster and wait until EMR reports it terminated."""
    emr.terminate_job_flows(JobFlowIds=[cluster_id])
    _until(lambda: emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"],
           lambda s: s in _DONE, budget_s=780, what=f"cluster {cluster_id} terminates")


def _launch(ctx, emr, subnet, service, node):
    """RunJobFlow with one primary, one core and one task node; retried while new roles propagate."""
    attempt = 0
    while True:
        try:
            cluster_id = emr.run_job_flow(
                Name=ctx.unique_name("sim2real-xsvc-igtag-"), ReleaseLabel=_RELEASE,
                Applications=[{"Name": "Hadoop"}], ServiceRole=service, JobFlowRole=node,
                VisibleToAllUsers=True,
                Tags=[_LABEL, {"Key": _GUARD_KEY, "Value": _GUARD_VALUE}],
                Instances={
                    "Ec2SubnetId": subnet, "KeepJobFlowAliveWhenNoSteps": True,
                    "TerminationProtected": False,
                    "InstanceGroups": [
                        {"Name": "primary", "InstanceRole": "MASTER", "InstanceType": _NODE_TYPE,
                         "InstanceCount": 1, "Market": "ON_DEMAND"},
                        {"Name": "core", "InstanceRole": "CORE", "InstanceType": _NODE_TYPE,
                         "InstanceCount": 1, "Market": "ON_DEMAND"},
                        {"Name": "task", "InstanceRole": "TASK", "InstanceType": _NODE_TYPE,
                         "InstanceCount": 1, "Market": "ON_DEMAND"},
                    ]})["JobFlowId"]
            break
        except ClientError as exc:
            attempt += 1
            if exc.response["Error"]["Code"] not in _LAUNCH_PROPAGATING or attempt >= 8:
                raise
            time.sleep(2 ** min(attempt, 4))
    ctx.on_cleanup(lambda cid=cluster_id: _terminate(emr, cid), holds_earlier=True)
    assert cluster_id.startswith("j-") and len(cluster_id) > 2, (
        f"RunJobFlow must return a j- cluster id, got {cluster_id!r}")
    return cluster_id


def _task_requested(emr, cluster_id, group_id):
    for page in emr.get_paginator("list_instance_groups").paginate(ClusterId=cluster_id):
        for g in page["InstanceGroups"]:
            if g["Id"] == group_id:
                return g["RequestedInstanceCount"]
    raise AssertionError(f"instance group {group_id} is not listed on cluster {cluster_id}")


def _with_new_permissions(fn, what):
    """Call fn(), retrying AccessDeniedException while a just-written policy propagates."""
    last = None
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            last = exc.response["Error"]
            if last["Code"] not in _PROPAGATING:
                raise
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"{what} still refused after 10 attempts: {last!r}")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Deny conditioned on a cluster tag refuses ModifyInstanceGroups sent with ClusterId, while
    the call naming only the instance group ID escapes it; removing the tag lifts the Deny.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-cluster-deny-modifyinstancegroup.html
    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-fine-grained-cluster-access.html
    """
    emr = ctx.client("emr")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    service, node = _cluster_roles(ctx, iam)
    subnet = _private_subnet(ctx, ctx.client("ec2"))
    cluster_id = _launch(ctx, emr, subnet, service, node)

    state = _until(lambda: emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"],
                   lambda s: s in _DONE | {"WAITING"}, budget_s=1200,
                   what=f"cluster {cluster_id} becomes ready")
    assert state == "WAITING", f"cluster {cluster_id} must reach WAITING, it is {state!r}"
    described = emr.describe_cluster(ClusterId=cluster_id)["Cluster"]
    cluster_arn = described["ClusterArn"]
    assert cluster_arn == f"arn:{partition}:elasticmapreduce:{ctx.region}:{ctx.account}:cluster/{cluster_id}", (
        f"unexpected ClusterArn {cluster_arn!r}")
    guard = {t["Key"]: t["Value"] for t in described.get("Tags", [])}.get(_GUARD_KEY)
    assert guard == _GUARD_VALUE, f"the cluster must carry its {_GUARD_KEY} tag, got {guard!r}"
    groups = {g["InstanceGroupType"]: g for page in emr.get_paginator("list_instance_groups")
              .paginate(ClusterId=cluster_id) for g in page["InstanceGroups"]}
    task_id = groups["TASK"]["Id"]
    assert task_id.startswith("ig-") and len(task_id) > 3, (
        f"the TASK group id must look like ig-..., got {task_id!r}")
    assert groups["TASK"]["RequestedInstanceCount"] == 1, (
        f"the TASK group starts at one node, got {groups['TASK']['RequestedInstanceCount']!r}")

    caller_name, caller_arn = _new_role(
        ctx, iam, "sim2real-xsvc-igtag-caller-", {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": "*", "Action": [
                "elasticmapreduce:ModifyInstanceGroups", "elasticmapreduce:ListInstanceGroups"]},
            {"Effect": "Deny", "Resource": "*", "Action": "elasticmapreduce:ModifyInstanceGroups",
             "Condition": {"StringEquals": {f"aws:ResourceTag/{_GUARD_KEY}": _GUARD_VALUE}}}]})
    issued = _with_new_permissions(
        lambda: sts.assume_role(RoleArn=caller_arn, RoleSessionName=_SESSION)["Credentials"],
        "assuming the caller role")
    caller = ctx.client("emr", creds={
        "aws_access_key_id": issued["AccessKeyId"],
        "aws_secret_access_key": issued["SecretAccessKey"],
        "aws_session_token": issued["SessionToken"]})
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{caller_name}/{_SESSION}"

    listed = _with_new_permissions(
        lambda: caller.list_instance_groups(ClusterId=cluster_id)["InstanceGroups"],
        "the caller listing the cluster's instance groups")
    assert task_id in {g["Id"] for g in listed}, f"the caller must see the TASK group, got {listed!r}"

    scoped = {"ClusterId": cluster_id,
              "InstanceGroups": [{"InstanceGroupId": task_id, "InstanceCount": 0}]}
    got = _refusal(lambda: caller.modify_instance_groups(**scoped))
    assert got == ("AccessDeniedException",
                   f"User: {session_arn} is not authorized to perform: "
                   f"elasticmapreduce:ModifyInstanceGroups on resource: {cluster_arn} "
                   f"with an explicit deny in an identity-based policy"), (
        f"ModifyInstanceGroups on the tagged cluster must be refused by the Deny, got {got!r}")
    held = _task_requested(emr, cluster_id, task_id)
    assert held == 1, f"the refused resize must leave the TASK group at 1 node, it requests {held!r}"

    caller.modify_instance_groups(
        InstanceGroups=[{"InstanceGroupId": task_id, "InstanceCount": 0}])
    shrunk = _until(lambda: _task_requested(emr, cluster_id, task_id), lambda n: n == 0,
                    budget_s=300, what="the TASK group requests 0 nodes after the group-id-only call")
    assert shrunk == 0, f"the group-id-only resize must apply, the TASK group requests {shrunk!r}"

    # Restore: with the tag gone the condition no longer matches, so the ClusterId call is allowed.
    emr.remove_tags(ResourceId=cluster_id, TagKeys=[_GUARD_KEY])
    regrow = {"ClusterId": cluster_id,
              "InstanceGroups": [{"InstanceGroupId": task_id, "InstanceCount": 1}]}
    _with_new_permissions(lambda: caller.modify_instance_groups(**regrow),
                          "ModifyInstanceGroups with ClusterId once the tag is removed")
    regrown = _until(lambda: _task_requested(emr, cluster_id, task_id), lambda n: n == 1,
                     budget_s=300, what="the TASK group requests 1 node after the restored call")
    assert regrown == 1, f"the restored ClusterId call must apply, the group requests {regrown!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
