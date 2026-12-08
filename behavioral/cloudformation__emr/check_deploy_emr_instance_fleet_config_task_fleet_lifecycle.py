"""deploy-emr-instance-fleet-config-task-fleet-lifecycle."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-emr-instance-fleet-config-task-fleet-lifecycle"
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


# ---- Check-specific: the template, then run(). ----

_NODE = "m5.xlarge"
_RELEASE = "emr-7.12.0"
_LABEL = {"Key": "sim2real", "Value": "cfn-emr-task-fleet"}
_CLUSTER_GONE = {"TERMINATED", "TERMINATED_WITH_ERRORS"}


def _tear(fn, *gone_codes):
    """Run one delete; only that resource's own not-found codes count as already deleted."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone_codes:
            raise


def _private_subnet(ctx, ec2):
    """A fresh VPC with one route-less subnet; S3 is reached through a gateway endpoint only."""
    zones = {z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]}
    offered = {o["Location"] for o in paginate(
        ec2, "describe_instance_type_offerings", "InstanceTypeOfferings",
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_NODE]}])}
    usable = sorted(zones & offered)
    assert usable, f"no available zone in {ctx.region} offers {_NODE}: {sorted(zones)!r}"
    marks = lambda kind: [{"ResourceType": kind, "Tags": [_LABEL]}]  # noqa: E731
    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=marks("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _remove_vpc(ec2, vpc))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.61.4.0/24", AvailabilityZone=usable[0],
                               TagSpecifications=marks("subnet"))["Subnet"]["SubnetId"]
    tables = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["RouteTables"]
    ec2.create_vpc_endpoint(VpcId=vpc, VpcEndpointType="Gateway",
                            ServiceName=f"com.amazonaws.{ctx.region}.s3",
                            RouteTableIds=[t["RouteTableId"] for t in tables],
                            TagSpecifications=marks("vpc-endpoint"))
    return subnet


def _remove_vpc(ec2, vpc):
    """Drop the VPC's endpoint, the groups EMR added (rules first), subnets, then the VPC."""
    where = [{"Name": "vpc-id", "Values": [vpc]}]
    eps = [e["VpcEndpointId"] for e in ec2.describe_vpc_endpoints(Filters=where)["VpcEndpoints"]
           if e["State"].lower() not in ("deleting", "deleted")]
    if eps:
        ec2.delete_vpc_endpoints(VpcEndpointIds=eps)
    wait = 2.0
    for attempt in range(10):
        try:
            extra = [g for g in ec2.describe_security_groups(Filters=where)["SecurityGroups"]
                     if g["GroupName"] != "default"]
            # EMR's groups reference each other in ingress and, for service access, egress rules.
            for g in extra:
                if g["IpPermissions"]:
                    ec2.revoke_security_group_ingress(GroupId=g["GroupId"],
                                                      IpPermissions=g["IpPermissions"])
                if g["IpPermissionsEgress"]:
                    ec2.revoke_security_group_egress(GroupId=g["GroupId"],
                                                     IpPermissions=g["IpPermissionsEgress"])
            for eni in ec2.describe_network_interfaces(Filters=where)["NetworkInterfaces"]:
                if eni["Status"] == "available":
                    ec2.delete_network_interface(NetworkInterfaceId=eni["NetworkInterfaceId"])
            for g in extra:
                ec2.delete_security_group(GroupId=g["GroupId"])
            for s in ec2.describe_subnets(Filters=where)["Subnets"]:
                ec2.delete_subnet(SubnetId=s["SubnetId"])
            ec2.delete_vpc(VpcId=vpc)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 45.0)


def _cluster_roles(ctx, iam):
    """An EMR service role and an EC2 node role with instance profile, both inline-scoped."""
    svc_role = ctx.unique_name("sim2real-cfnemr-svc-")[:64]
    ec2_role = ctx.unique_name("sim2real-cfnemr-ec2-")[:64]

    def trusting(service):
        return json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": service}}]})

    ec2_arn = iam.create_role(RoleName=ec2_role, Tags=[_LABEL],
                              AssumeRolePolicyDocument=trusting("ec2.amazonaws.com"))["Role"]["Arn"]
    ctx.on_cleanup(lambda: _tear(lambda: iam.delete_role(RoleName=ec2_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=ec2_role, PolicyName="emr-node", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "elasticmapreduce:DescribeCluster", "elasticmapreduce:ListInstanceFleets",
            "elasticmapreduce:ListBootstrapActions"]}]}))
    ctx.on_cleanup(lambda: _tear(lambda: iam.delete_role_policy(
        RoleName=ec2_role, PolicyName="emr-node"), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=ec2_role, Tags=[_LABEL])
    ctx.on_cleanup(lambda: _tear(lambda: iam.delete_instance_profile(
        InstanceProfileName=ec2_role), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=ec2_role, RoleName=ec2_role)
    ctx.on_cleanup(lambda: _tear(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=ec2_role, RoleName=ec2_role), "NoSuchEntity"))

    iam.create_role(RoleName=svc_role, Tags=[_LABEL],
                    AssumeRolePolicyDocument=trusting("elasticmapreduce.amazonaws.com"))
    ctx.on_cleanup(lambda: _tear(lambda: iam.delete_role(RoleName=svc_role), "NoSuchEntity"))
    ec2_ops = ["ec2:" + op for op in (
        "Describe*", "CreateSecurityGroup", "DeleteSecurityGroup", "AuthorizeSecurityGroupIngress",
        "AuthorizeSecurityGroupEgress", "RevokeSecurityGroupIngress", "RevokeSecurityGroupEgress",
        "CreateLaunchTemplate", "CreateLaunchTemplateVersion", "DeleteLaunchTemplate",
        "DeleteLaunchTemplateVersions", "CreateFleet", "RunInstances", "TerminateInstances",
        "CreateTags", "DeleteTags", "CreateNetworkInterface", "DeleteNetworkInterface",
        "DetachNetworkInterface", "ModifyInstanceAttribute", "DetachVolume", "DeleteVolume")]
    iam.put_role_policy(RoleName=svc_role, PolicyName="emr-service", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": "*", "Action": ec2_ops + [
                "iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies",
                "iam:GetInstanceProfile", "iam:ListInstanceProfiles"]},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": ec2_arn}]}))
    ctx.on_cleanup(lambda: _tear(lambda: iam.delete_role_policy(
        RoleName=svc_role, PolicyName="emr-service"), "NoSuchEntity"))
    return svc_role, ec2_role


def _launch(ctx, emr, subnet, svc_role, ec2_role):
    """RunJobFlow with one-node primary and core fleets; retried only while new roles propagate."""
    def fleet(kind):
        return {"InstanceFleetType": kind, "TargetOnDemandCapacity": 1,
                "InstanceTypeConfigs": [{"InstanceType": _NODE}]}

    wait = 2.0
    for attempt in range(10):
        try:
            return emr.run_job_flow(
                Name=ctx.unique_name("sim2real-cfnemr-"), ReleaseLabel=_RELEASE,
                ServiceRole=svc_role, JobFlowRole=ec2_role, VisibleToAllUsers=True,
                Tags=[_LABEL], AutoTerminationPolicy={"IdleTimeout": 3600},
                Instances={"Ec2SubnetId": subnet, "KeepJobFlowAliveWhenNoSteps": True,
                           "TerminationProtected": False,
                           "InstanceFleets": [fleet("MASTER"), fleet("CORE")]},
            )["JobFlowId"]
        except ClientError as exc:
            # New roles and instance profiles reach EMR late, as either of these two refusals.
            err = exc.response["Error"]
            propagating = err["Code"] in ("ValidationException", "AccessDeniedException") and re.search(
                r"role|instance ?profile", err.get("Message", ""), re.I)
            if not propagating or attempt == 9:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 30.0)
    raise AssertionError("RunJobFlow never accepted the new roles")


def _settle(fn, done, timeout_s, what):
    """Poll ``fn()`` until ``done(result)``, backing off from 2 s to 20 s; raise with the last read."""
    end, pause = time.monotonic() + timeout_s, 2.0
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached in {timeout_s:.0f}s; last read {result!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _terminate(emr, cluster_id):
    """Terminate the cluster and wait until it is terminal, so its roles and VPC outlive it."""
    emr.terminate_job_flows(JobFlowIds=[cluster_id])
    _settle(lambda: emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"],
            lambda state: state in _CLUSTER_GONE, 900.0, "cluster termination")


def _wait_waiting(emr, cluster_id):
    """Poll DescribeCluster until WAITING; a cluster that ends first fails with its reason."""
    def status():
        st = emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]
        assert st["State"] not in _CLUSTER_GONE | {"TERMINATING"}, (
            f"cluster stopped before WAITING: {st!r}")
        return st

    _settle(status, lambda st: st["State"] == "WAITING", 1200.0, "cluster state WAITING")


def _fleets(emr, cluster_id):
    return {f["Id"]: f for f in paginate(emr, "list_instance_fleets", "InstanceFleets",
                                         ClusterId=cluster_id)}


_FLEET_NAME = "cfn-task-burst"


def _template():
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Cluster": {"Type": "String"}},
        "Resources": {"TaskFleet": {"Type": "AWS::EMR::InstanceFleetConfig", "Properties": {
            "ClusterId": {"Ref": "Cluster"},
            "InstanceFleetType": "TASK",
            "Name": _FLEET_NAME,
            "TargetOnDemandCapacity": 1,
            "TargetSpotCapacity": 0,
            "InstanceTypeConfigs": [{"InstanceType": _NODE, "WeightedCapacity": 1}],
        }}},
        "Outputs": {
            "FleetRef": {"Value": {"Ref": "TaskFleet"}},
            "FleetId": {"Value": {"Fn::GetAtt": ["TaskFleet", "InstanceFleetId"]}},
        },
    })


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A stack's AWS::EMR::InstanceFleetConfig adds a TASK fleet EMR lists with the template's
    name, targets and type and runs one node; deleting the stack sets the fleet's targets to zero.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-emr-instancefleetconfig.html
    """
    cf, emr = ctx.client("cloudformation"), ctx.client("emr")
    ec2, iam = ctx.client("ec2"), ctx.client("iam")

    subnet = _private_subnet(ctx, ec2)
    svc_role, ec2_role = _cluster_roles(ctx, iam)
    cluster_id = _launch(ctx, emr, subnet, svc_role, ec2_role)
    ctx.on_cleanup(lambda: _terminate(emr, cluster_id))
    assert re.fullmatch(r"j-[A-Z0-9]+", cluster_id), f"JobFlowId has the form {cluster_id!r}"
    _wait_waiting(emr, cluster_id)
    before = _fleets(emr, cluster_id)
    kinds = sorted(f["InstanceFleetType"] for f in before.values())
    assert kinds == ["CORE", "MASTER"], f"fleet types before the stack: {kinds!r}"

    stack = ctx.unique_name("sim2real-cfnemr-fleet-")
    stack_id = create_stack(ctx, cf, stack, _template(),
                            Parameters=[{"ParameterKey": "Cluster", "ParameterValue": cluster_id}])
    status = wait_stack(cf, stack_id, timeout_s=1500.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    out = stack_outputs(cf, stack_id)
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="TaskFleet")["StackResourceDetail"]["PhysicalResourceId"]
    assert re.fullmatch(r"if-[A-Z0-9]+", out["FleetRef"]), f"Ref has the form {out['FleetRef']!r}"
    assert out["FleetId"] == out["FleetRef"] == physical, (
        f"GetAtt InstanceFleetId {out['FleetId']!r}, Ref {out['FleetRef']!r} and physical id "
        f"{physical!r} differ")

    # The Ref against EMR's own paginated listing of the cluster, polled until it settles.
    listed = until(lambda: _fleets(emr, cluster_id), lambda fl: out["FleetRef"] in fl)
    added = sorted(set(listed) - set(before))
    assert added == [out["FleetRef"]], f"fleets the stack added: {added!r}"
    fleet = listed[out["FleetRef"]]
    seen = (fleet["Name"], fleet["InstanceFleetType"], fleet["TargetOnDemandCapacity"],
            fleet["TargetSpotCapacity"],
            [(s["InstanceType"], s["WeightedCapacity"]) for s in fleet["InstanceTypeSpecifications"]])
    assert seen == (_FLEET_NAME, "TASK", 1, 0, [(_NODE, 1)]), f"EMR lists the fleet as {seen!r}"

    def running():
        f = _fleets(emr, cluster_id)[out["FleetRef"]]
        assert f["Status"]["State"] not in ("TERMINATING", "TERMINATED", "SUSPENDED"), (
            f"task fleet left provisioning: {f['Status']!r}")
        return f

    fleet = _settle(running, lambda f: f["Status"]["State"] == "RUNNING", 900.0, "task fleet RUNNING")
    got = (fleet["ProvisionedOnDemandCapacity"], fleet["ProvisionedSpotCapacity"])
    assert got == (1, 0), f"running task fleet provisioned on-demand/spot {got!r}, expected (1, 0)"
    nodes = _settle(lambda: paginate(emr, "list_instances", "Instances", ClusterId=cluster_id,
                                     InstanceFleetId=out["FleetRef"], InstanceStates=["RUNNING"]),
                    lambda n: len(n) == 1, 300.0, "one RUNNING task node")
    node = (nodes[0]["InstanceType"], nodes[0]["Market"], nodes[0]["InstanceFleetId"])
    assert node == (_NODE, "ON_DEMAND", out["FleetRef"]), f"the task node reads {node!r}"

    # EMR cannot remove a fleet from a cluster: the stack delete shrinks it to zero instead.
    delete_stack(cf, stack_id)
    after = until(lambda: _fleets(emr, cluster_id),
                  lambda fl: out["FleetRef"] in fl
                  and fl[out["FleetRef"]]["TargetOnDemandCapacity"] == 0, timeout_s=300.0)
    left = after[out["FleetRef"]]
    seen = (left["Name"], left["InstanceFleetType"], left["TargetOnDemandCapacity"],
            left["TargetSpotCapacity"], sorted(after) == sorted(listed))
    assert seen == (_FLEET_NAME, "TASK", 0, 0, True), (
        f"after the stack delete EMR lists the fleet as {seen!r}")
    shrunk = _settle(lambda: _fleets(emr, cluster_id)[out["FleetRef"]],
                     lambda f: f["ProvisionedOnDemandCapacity"] == 0, 900.0, "fleet shrunk to 0")
    assert shrunk["ProvisionedSpotCapacity"] == 0, f"spot capacity left: {shrunk!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
