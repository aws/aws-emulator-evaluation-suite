"""deploy-emr-task-instance-group-config-round-trip."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-emr-task-instance-group-config-round-trip"
GROUP = "deploy"
SERVICES = ["cloudformation", "emr"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


# ---- Check-specific: the network and roles the cluster needs, the template, then run(). ----

_RELEASE = "emr-7.12.0"
_NODE = "m5.xlarge"
_VPC_CIDR = "10.73.0.0/16"
_SUBNET_CIDR = "10.73.8.0/24"
_STACK_CREATE_S = 1500.0  # a cluster launch, then the task group joining it
_STACK_UPDATE_S = 900.0
_NODE_WAIT_S = 600.0
_TEARDOWN_S = 900.0
_LIVE = ["STARTING", "BOOTSTRAPPING", "RUNNING", "WAITING"]
_YARN = [{"Classification": "yarn-site",
          "ConfigurationProperties": {"yarn.nodemanager.vmem-check-enabled": "false"}}]
_EC2_OPS = ("AuthorizeSecurityGroupEgress", "AuthorizeSecurityGroupIngress",
            "RevokeSecurityGroupEgress", "RevokeSecurityGroupIngress", "CreateSecurityGroup",
            "DeleteSecurityGroup", "CreateFleet", "CreateLaunchTemplate",
            "CreateLaunchTemplateVersion", "DeleteLaunchTemplate", "DeleteLaunchTemplateVersions",
            "CreateNetworkInterface", "DeleteNetworkInterface", "DetachNetworkInterface",
            "CreateTags", "DeleteTags", "RunInstances", "TerminateInstances",
            "ModifyInstanceAttribute", "DeleteVolume", "DetachVolume", "Describe*")


def _tag(name):
    return [{"Key": "sim2real", "Value": name}]


def _drop_network(ctx, ec2, vpc_id):
    """Delete the VPC once nothing runs in it: endpoints, EMR's own groups, subnets, then the VPC."""
    in_vpc = [{"Name": "vpc-id", "Values": [vpc_id]}]
    left = ctx.time_left()
    deadline = time.monotonic() + (_TEARDOWN_S if left is None else min(_TEARDOWN_S, left))
    while True:
        busy = [i["InstanceId"] for r in paginate(ec2, "describe_instances", "Reservations",
                                                   Filters=in_vpc)
                for i in r["Instances"] if i["State"]["Name"] != "terminated"]
        listed = ec2.describe_vpc_endpoints(Filters=in_vpc)["VpcEndpoints"]
        endpoints = [e["VpcEndpointId"] for e in listed if e["State"].lower() != "deleted"]
        live_eps = [e["VpcEndpointId"] for e in listed
                    if e["State"].lower() not in ("deleted", "deleting")]
        if live_eps:
            ec2.delete_vpc_endpoints(VpcEndpointIds=live_eps)
        enis = [n["NetworkInterfaceId"] for n in ec2.describe_network_interfaces(
            Filters=in_vpc)["NetworkInterfaces"]]
        if not busy and not endpoints and not enis:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"VPC {vpc_id} still holds instances {busy!r}, endpoints {endpoints!r}, "
                f"interfaces {enis!r} after {_TEARDOWN_S:.0f}s")
        time.sleep(2)
    groups = [g for g in ec2.describe_security_groups(Filters=in_vpc)["SecurityGroups"]
              if g["GroupName"] != "default"]
    for g in groups:  # EMR's managed groups reference each other: clear every rule first
        if g.get("IpPermissions"):
            ec2.revoke_security_group_ingress(GroupId=g["GroupId"],
                                              IpPermissions=g["IpPermissions"])
        if g.get("IpPermissionsEgress"):
            ec2.revoke_security_group_egress(GroupId=g["GroupId"],
                                             IpPermissions=g["IpPermissionsEgress"])
    for g in groups:
        ec2.delete_security_group(GroupId=g["GroupId"])
    for s in ec2.describe_subnets(Filters=in_vpc)["Subnets"]:
        ec2.delete_subnet(SubnetId=s["SubnetId"])
    ec2.delete_vpc(VpcId=vpc_id)


def _private_subnet(ctx, ec2, label):
    """A VPC whose one subnet, in a zone offering the node type, reaches only S3 (a gateway)."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_NODE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_NODE}; offerings {sorted(offered)!r}"

    def spec(kind):
        return [{"ResourceType": kind, "Tags": _tag(label) + [{"Key": "Name", "Value": label}]}]

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_network(ctx, ec2, vpc_id))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id],
                                         WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zones[0],
                                  TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    main_table = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": "association.main", "Values": ["true"]}])["RouteTables"][0]["RouteTableId"]
    s3 = sorted({d["ServiceName"] for d in paginate(
        ec2, "describe_vpc_endpoint_services", "ServiceDetails",
        Filters=[{"Name": "service-type", "Values": ["Gateway"]}])
        if d["ServiceName"].endswith(f".{ctx.region}.s3")})
    assert len(s3) == 1, f"S3 endpoint services for {ctx.region}: {s3!r}"
    ec2.create_vpc_endpoint(VpcId=vpc_id, VpcEndpointType="Gateway", ServiceName=s3[0],
                            RouteTableIds=[main_table], TagSpecifications=spec("vpc-endpoint"))
    return subnet_id


def _template(cluster_name, task_name, subnet_id, with_task=True):
    def group(name):
        return {"InstanceCount": 1, "InstanceType": _NODE, "Market": "ON_DEMAND", "Name": name}

    def trust(service):
        return {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}

    def inline(name, statements):
        return [{"PolicyName": name,
                 "PolicyDocument": {"Version": "2012-10-17", "Statement": statements}}]

    resources = {
        "NodeRole": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": trust("ec2.amazonaws.com"),
            "Policies": inline("emr-node", [{"Effect": "Allow", "Resource": "*", "Action": [
                "elasticmapreduce:DescribeCluster", "elasticmapreduce:ListBootstrapActions",
                "elasticmapreduce:ListClusters", "elasticmapreduce:ListInstanceGroups",
                "ec2:DescribeInstances", "ec2:DescribeTags"]}])}},
        "NodeProfile": {"Type": "AWS::IAM::InstanceProfile",
                        "Properties": {"Roles": [{"Ref": "NodeRole"}]}},
        "ServiceRole": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": trust("elasticmapreduce.amazonaws.com"),
            "Policies": inline("emr-service", [
                {"Effect": "Allow", "Resource": "*", "Action": [f"ec2:{op}" for op in _EC2_OPS] + [
                    "iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies",
                    "iam:ListInstanceProfiles", "iam:GetInstanceProfile"]},
                {"Effect": "Allow", "Action": "iam:PassRole",
                 "Resource": {"Fn::GetAtt": ["NodeRole", "Arn"]}}])}},
    }
    resources["Cluster"] = {"Type": "AWS::EMR::Cluster", "Properties": {
        "Name": cluster_name, "ReleaseLabel": _RELEASE, "Applications": [{"Name": "Hadoop"}],
        "JobFlowRole": {"Ref": "NodeProfile"}, "ServiceRole": {"Ref": "ServiceRole"},
        "VisibleToAllUsers": True,
        "AutoTerminationPolicy": {"IdleTimeout": 3600},
        "Instances": {"Ec2SubnetId": subnet_id, "KeepJobFlowAliveWhenNoSteps": True,
                      "TerminationProtected": False,
                      "MasterInstanceGroup": group("primary"), "CoreInstanceGroup": group("core")},
    }}
    outputs = {"ClusterRef": {"Value": {"Ref": "Cluster"}}}
    if with_task:
        resources["TaskGroup"] = {"Type": "AWS::EMR::InstanceGroupConfig", "Properties": {
            "JobFlowId": {"Ref": "Cluster"}, "InstanceRole": "TASK", "InstanceCount": 1,
            "InstanceType": _NODE, "Market": "ON_DEMAND", "Name": task_name,
            "Configurations": _YARN,
        }}
        outputs["TaskRef"] = {"Value": {"Ref": "TaskGroup"}}
        outputs["TaskGroupId"] = {"Value": {"Fn::GetAtt": ["TaskGroup", "InstanceGroupId"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _active_cluster_ids(emr):
    return {c["Id"] for c in paginate(emr, "list_clusters", "Clusters", ClusterStates=_LIVE)}


def _group(emr, cluster_id, group_id):
    """The cluster's instance groups listed under ``group_id`` (every page)."""
    return [g for g in paginate(emr, "list_instance_groups", "InstanceGroups", ClusterId=cluster_id)
            if g["Id"] == group_id]


def _group_nodes(emr, cluster_id, group_id, states):
    return paginate(emr, "list_instances", "Instances", ClusterId=cluster_id,
                    InstanceGroupId=group_id, InstanceStates=states)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A CloudFormation TASK InstanceGroupConfig joins its stack's EMR cluster as a running node.

    EMR lists the group under Ref with the template's properties; dropping it shrinks it to no node,
    and deleting the stack terminates the cluster.
    """
    cf = ctx.client("cloudformation")
    emr = ctx.client("emr")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-xsvc-igc-")
    cluster_name = ctx.unique_name("sim2real-xsvc-igc-cluster-")
    task_name = ctx.unique_name("sim2real-xsvc-igc-task-")

    subnet_id = _private_subnet(ctx, ec2, stack)

    stack_id = create_stack(ctx, cf, stack, _template(cluster_name, task_name, subnet_id),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_STACK_CREATE_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    cluster_id = out["ClusterRef"]
    assert re.fullmatch(r"j-[A-Z0-9]+", cluster_id), (
        f"the cluster's Ref is not a j- id ({len(cluster_id)} chars)")
    task_id = out["TaskRef"]
    assert re.fullmatch(r"ig-[A-Z0-9]+", task_id), (
        f"the task group's Ref is not an ig- id ({len(task_id)} chars)")

    # Ref of the cluster against an independent list, Ref of the group against the cluster's list.
    active = until(lambda: _active_cluster_ids(emr), lambda ids: cluster_id in ids)
    assert cluster_id in active, f"ListClusters lacks the stack's cluster among {len(active)}"
    listed = until(lambda: _group(emr, cluster_id, task_id), bool)
    assert len(listed) == 1, f"ListInstanceGroups holds {len(listed)} groups under the Ref"
    task = listed[0]
    assert out["TaskGroupId"] == task["Id"] == task_id, (
        f"GetAtt InstanceGroupId {out['TaskGroupId']!r}, listed {task['Id']!r}, Ref {task_id!r}"
    )
    got = {k: task.get(k) for k in ("Name", "InstanceGroupType", "InstanceType", "Market",
                                    "RequestedInstanceCount", "Configurations")}
    want = {"Name": task_name, "InstanceGroupType": "TASK", "InstanceType": _NODE,
            "Market": "ON_DEMAND", "RequestedInstanceCount": 1,
            "Configurations": [{"Classification": c["Classification"],
                                "Properties": c["ConfigurationProperties"]} for c in _YARN]}
    assert got == want, f"task group reads {got!r}, expected {want!r}"

    # The group's use: EMR runs one node for it, an EC2 instance of the declared type and subnet.
    nodes = until(lambda: _group_nodes(emr, cluster_id, task_id, ["RUNNING"]),
                  lambda n: len(n) == 1, timeout_s=_NODE_WAIT_S)
    node_id = nodes[0]["Ec2InstanceId"]
    assert re.fullmatch(r"i-[0-9a-f]+", node_id), (
        f"the task node's Ec2InstanceId is not an i- id ({len(node_id)} chars)")
    instance = paginate(ec2, "describe_instances", "Reservations",
                        InstanceIds=[node_id])[0]["Instances"][0]
    emr_tags = {t["Key"]: t["Value"] for t in instance.get("Tags", [])
                if t["Key"] in ("aws:elasticmapreduce:job-flow-id",
                                "aws:elasticmapreduce:instance-group-role")}
    seen = (instance["State"]["Name"], instance["InstanceType"], instance["SubnetId"], emr_tags)
    assert seen == ("running", _NODE, subnet_id, {
        "aws:elasticmapreduce:job-flow-id": cluster_id,
        "aws:elasticmapreduce:instance-group-role": "TASK",
    }), f"the task node reads (state, type, subnet, EMR tags) {seen!r}"

    # Dropping the resource: the same cluster keeps answering while the group's node goes away.
    cf.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_IAM"],
                    TemplateBody=_template(cluster_name, task_name, subnet_id, with_task=False))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_UPDATE_S)
    assert status == "UPDATE_COMPLETE", (
        f"task-dropping update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after = until(lambda: _group(emr, cluster_id, task_id),
                  lambda g: len(g) == 1 and g[0]["RequestedInstanceCount"] == 0)
    assert after[0]["InstanceGroupType"] == "TASK", f"dropped group reads {after[0]!r}"
    gone = until(lambda: paginate(ec2, "describe_instances", "Reservations",
                                  InstanceIds=[node_id])[0]["Instances"][0]["State"]["Name"],
                 lambda s: s == "terminated", timeout_s=_NODE_WAIT_S)
    assert gone == "terminated", f"the dropped group's node is {gone!r}"
    live = _group_nodes(emr, cluster_id, task_id, ["AWAITING_FULFILLMENT", "PROVISIONING",
                                                   "BOOTSTRAPPING", "RUNNING"])
    assert live == [], f"the dropped group still has {len(live)} live nodes"
    state = emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"]
    assert state == "WAITING", f"the cluster is {state!r} after its task group was dropped"

    delete_stack(cf, stack_id)
    ended = emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]
    assert (ended["State"], ended["StateChangeReason"].get("Code")) == (
        "TERMINATED", "USER_REQUEST"), f"after the stack delete the cluster reads {ended!r}"
    active = until(lambda: _active_cluster_ids(emr), lambda ids: cluster_id not in ids)
    assert cluster_id not in active, "ListClusters still lists the deleted stack's cluster"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
