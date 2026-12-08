"""deploy-emr-instance-fleet-config-unknown-cluster-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-emr-instance-fleet-config-unknown-cluster-rejected"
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
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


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


_FLEET_NAME = "cfn-task-probe"
# A well-formed cluster id no cluster carries.
_ABSENT_CLUSTER = "j-1NONEXISTENT0"
_REJECTED = (
    "Specified job flow ID not valid. "
    "(Service: Emr, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _template():
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Cluster": {"Type": "String"}},
        "Resources": {"TaskFleet": {"Type": "AWS::EMR::InstanceFleetConfig", "Properties": {
            "ClusterId": {"Ref": "Cluster"},
            "InstanceFleetType": "TASK",
            "Name": _FLEET_NAME,
            "TargetOnDemandCapacity": 1,
            "InstanceTypeConfigs": [{"InstanceType": _NODE}],
        }}},
        "Outputs": {"FleetRef": {"Value": {"Ref": "TaskFleet"}}},
    })


def _deploy(ctx, cf, cluster_id):
    return create_stack(ctx, cf, ctx.unique_name("sim2real-cfnemr-probe-"), _template(),
                        Parameters=[{"ParameterKey": "Cluster", "ParameterValue": cluster_id}])


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """An AWS::EMR::InstanceFleetConfig naming a cluster id no cluster has fails and rolls back,
    while the same template naming a live fleet cluster adds its TASK fleet.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-emr-instancefleetconfig.html
    """
    cf, emr = ctx.client("cloudformation"), ctx.client("emr")
    ec2, iam = ctx.client("ec2"), ctx.client("iam")

    bad_id = _deploy(ctx, cf, _ABSENT_CLUSTER)
    subnet = _private_subnet(ctx, ec2)
    svc_role, ec2_role = _cluster_roles(ctx, iam)
    cluster_id = _launch(ctx, emr, subnet, svc_role, ec2_role)
    ctx.on_cleanup(lambda: _terminate(emr, cluster_id))
    assert re.fullmatch(r"j-[A-Z0-9]+", cluster_id), f"JobFlowId has the form {cluster_id!r}"

    status = wait_stack(cf, bad_id, timeout_s=900.0)
    events = stack_events(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"stack on an absent cluster ended {status!r}"
    rows = validation_rows(cf, bad_id)
    reason = failed_reason(events, "TaskFleet")
    got = handler_reason(reason, ctx.account)
    assert (rows, got) == ([], _REJECTED), (
        f"validation rows {rows!r}; handler reason {got!r}, expected {_REJECTED!r}")

    # Control: the same template with a cluster that exists deploys and adds exactly one fleet.
    _wait_waiting(emr, cluster_id)
    before = _fleets(emr, cluster_id)
    good_id = _deploy(ctx, cf, cluster_id)
    status = wait_stack(cf, good_id, timeout_s=1500.0)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}")
    ref = stack_outputs(cf, good_id)["FleetRef"]
    assert re.fullmatch(r"if-[A-Z0-9]+", ref), f"Ref has the form {ref!r}"
    listed = until(lambda: _fleets(emr, cluster_id), lambda fl: ref in fl)
    added = sorted(set(listed) - set(before))
    seen = (added, listed[ref]["Name"], listed[ref]["InstanceFleetType"],
            listed[ref]["TargetOnDemandCapacity"])
    assert seen == ([ref], _FLEET_NAME, "TASK", 1), f"the control stack added {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
