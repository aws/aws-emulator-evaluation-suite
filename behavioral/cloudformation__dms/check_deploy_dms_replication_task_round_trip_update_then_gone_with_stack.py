"""deploy-dms-replication-task-round-trip-update-then-gone-with-stack."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-dms-replication-task-round-trip-update-then-gone-with-stack"
GROUP = "deploy"
SERVICES = ["cloudformation", "dms"]

# ---- CloudFormation helpers. ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 1500.0  # per stack: a replication instance delete takes minutes


def _pause(attempt):
    """Poll backoff, 2 s growing to 30 s, so a long deploy stays within the call budget."""
    time.sleep(min(2 * 1.5 ** attempt, 30.0))


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId with backoff until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    attempt = 0
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        _pause(attempt)
        attempt += 1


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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` with backoff until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    attempt = 0
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        _pause(attempt)
        attempt += 1


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` with backoff until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    attempt = 0
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        _pause(attempt)
        attempt += 1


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


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the network, the template, then run(). ----

_INSTANCE_CLASS = "dms.t3.small"
_VPC_ROLE = "dms-vpc-role"  # DMS looks this role up by this exact name to place its interfaces.
_VPC_ROLE_ACTIONS = [
    "ec2:CreateNetworkInterface", "ec2:DeleteNetworkInterface", "ec2:DescribeAvailabilityZones",
    "ec2:DescribeDhcpOptions", "ec2:DescribeInternetGateways", "ec2:DescribeNetworkInterfaces",
    "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets", "ec2:DescribeVpcs",
    "ec2:ModifyNetworkInterfaceAttribute",
]
_TASK_GONE = ("ResourceNotFoundFault", "No tasks found using provided filter.")
_TASK_GONE_ON_MODIFY = "Replication Task does not exist for Arn : {arn}"
_TASK_GONE_ON_TAGS = "Could not find a ReplicationTask matching the resource name: {arn}"


def _gone_ok(undo, *codes):
    """A cleanup running ``undo()``; only the resource's own not-found ``codes`` mean done."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _backoff_call(fn, retry_code, attempts=8):
    """``fn()``, retried with backoff while it answers ``retry_code`` (IAM propagation only)."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _instance_listed(dms, instance):
    """Whether DMS still lists the replication instance by its identifier."""
    try:
        return bool(paginate(dms, "describe_replication_instances", "ReplicationInstances",
                             Filters=[{"Name": "replication-instance-id", "Values": [instance]}]))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundFault":
            return False
        raise


def _drop_vpc_role(iam, dms, role, instance):
    """Delete the DMS network role once this check's replication instance is gone."""
    until(lambda: _instance_listed(dms, instance), lambda listed: not listed, 900.0)
    iam.delete_role(RoleName=role)


def _use_vpc_role(ctx, iam, dms, instance):
    """Create the fixed-name DMS network role only when the account lacks it; undo only ours."""
    try:
        iam.get_role(RoleName=_VPC_ROLE)
        return
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "dms.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=_VPC_ROLE, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["RoleName"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_vpc_role(iam, dms, role, instance), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": _VPC_ROLE_ACTIONS, "Resource": "*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="sim2real-dms-network",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(
        RoleName=role, PolicyName="sim2real-dms-network"), "NoSuchEntity"))


def _two_zones(ec2, dms):
    """Two available zones where DMS offers the instance class."""
    offered = set()
    for row in paginate(dms, "describe_orderable_replication_instances",
                        "OrderableReplicationInstances"):
        if row["ReplicationInstanceClass"] == _INSTANCE_CLASS:
            offered.update(row.get("AvailabilityZones", []))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert len(zones) >= 2, f"{_INSTANCE_CLASS} is offered in zones {sorted(offered)!r} only"
    return zones[:2]


def _vpc_interfaces(ec2, vpc_id):
    return paginate(ec2, "describe_network_interfaces", "NetworkInterfaces",
                    Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])


def _drop_subnet(ec2, subnet_id):
    """Delete a subnet, waiting out interfaces DMS is still releasing (bounded backoff)."""
    _backoff_call(lambda: ec2.delete_subnet(SubnetId=subnet_id), "DependencyViolation", 10)


def _network(ctx, ec2, dms, name):
    """A tagged VPC with two private subnets and a DMS subnet group over them."""
    tag = [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}]
    vpc_id = ec2.create_vpc(CidrBlock="10.83.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnets = []
    for index, zone in enumerate(_two_zones(ec2, dms)):
        sid = ec2.create_subnet(VpcId=vpc_id, CidrBlock=f"10.83.{index + 1}.0/24",
                                AvailabilityZone=zone, TagSpecifications=[
                                    {"ResourceType": "subnet", "Tags": tag}])["Subnet"]["SubnetId"]
        ctx.on_cleanup(_gone_ok(lambda s=sid: _drop_subnet(ec2, s), "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    _backoff_call(lambda: dms.create_replication_subnet_group(
        ReplicationSubnetGroupIdentifier=name,
        ReplicationSubnetGroupDescription="sim2real replication task deploy",
        SubnetIds=subnets, Tags=[{"Key": "sim2real", "Value": name}]), "AccessDeniedFault")
    ctx.on_cleanup(_gone_ok(lambda: dms.delete_replication_subnet_group(
        ReplicationSubnetGroupIdentifier=name), "ResourceNotFoundFault"))
    return vpc_id


def _mappings(*tables):
    return {"rules": [{
        "rule-type": "selection", "rule-id": str(i + 1), "rule-name": f"keep-{table}",
        "object-locator": {"schema-name": "warehouse", "table-name": table},
        "rule-action": "include"} for i, table in enumerate(tables)]}


def _template(names, mappings, task_tag):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"DbPassword": {"Type": "String", "NoEcho": True}},
        "Resources": {
            "Instance": {"Type": "AWS::DMS::ReplicationInstance", "Properties": {
                "ReplicationInstanceIdentifier": names["instance"],
                "ReplicationInstanceClass": _INSTANCE_CLASS,
                "AllocatedStorage": 50,
                "MultiAZ": False,
                "PubliclyAccessible": False,
                "ReplicationSubnetGroupIdentifier": names["group"],
            }},
            "Source": {"Type": "AWS::DMS::Endpoint", "Properties": {
                "EndpointIdentifier": names["source"], "EndpointType": "source",
                "EngineName": "mysql", "ServerName": "orders-source.example.com", "Port": 3306,
                "Username": "migrator", "Password": {"Ref": "DbPassword"},
            }},
            "Target": {"Type": "AWS::DMS::Endpoint", "Properties": {
                "EndpointIdentifier": names["target"], "EndpointType": "target",
                "EngineName": "postgres", "ServerName": "orders-target.example.com",
                "Port": 5432, "DatabaseName": "warehouse",
                "Username": "migrator", "Password": {"Ref": "DbPassword"},
            }},
            "Task": {"Type": "AWS::DMS::ReplicationTask", "Properties": {
                "ReplicationTaskIdentifier": names["task"],
                "MigrationType": "full-load",
                "ReplicationInstanceArn": {"Ref": "Instance"},
                "SourceEndpointArn": {"Ref": "Source"},
                "TargetEndpointArn": {"Ref": "Target"},
                "TableMappings": json.dumps(mappings),
                "Tags": [{"Key": "sim2real-task", "Value": task_tag}],
            }},
        },
        "Outputs": {
            "TaskRef": {"Value": {"Ref": "Task"}},
            "TaskArn": {"Value": {"Fn::GetAtt": ["Task", "ReplicationTaskArn"]}},
            "InstanceRef": {"Value": {"Ref": "Instance"}},
            "SourceRef": {"Value": {"Ref": "Source"}},
            "TargetRef": {"Value": {"Ref": "Target"}},
        },
    })


def _tasks_named(dms, task):
    return paginate(dms, "describe_replication_tasks", "ReplicationTasks",
                    Filters=[{"Name": "replication-task-id", "Values": [task]}])


def _own_tags(dms, arn):
    rows = dms.list_tags_for_resource(ResourceArn=arn)["TagList"]
    return {t["Key"]: t["Value"] for t in rows if not t["Key"].startswith("aws:")}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation DMS replication task reads back through DMS with its template's properties.

    Ref and GetAtt equal the task DMS lists by name; an in-place mapping update keeps the same task,
    and deleting the stack leaves DMS reporting no such task.
    """
    cf = ctx.client("cloudformation")
    dms = ctx.client("dms")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-cfndmstask-")
    names = {"group": base, "instance": f"{base}-ri", "source": f"{base}-src",
             "target": f"{base}-dst", "task": f"{base}-task"}

    _use_vpc_role(ctx, iam, dms, names["instance"])
    vpc_id = _network(ctx, ec2, dms, base)
    password = {"ParameterKey": "DbPassword", "ParameterValue": uuid.uuid4().hex + "Aa9"}

    stack_id = create_stack(ctx, cf, base, _template(names, _mappings("orders"), "first"),
                            Parameters=[password])
    status = wait_stack(cf, stack_id, timeout_s=1800.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)

    listed = until(lambda: _tasks_named(dms, names["task"]),
                   lambda rows: len(rows) == 1 and rows[0]["Status"] == "ready", 300.0)
    task = listed[0]
    partition = stack_id.split(":")[1]
    arn_prefix = f"arn:{partition}:dms:{ctx.region}:{ctx.account}:task:"
    for key, kind in (("TaskArn", "task"), ("InstanceRef", "rep"), ("SourceRef", "endpoint"),
                      ("TargetRef", "endpoint")):
        prefix = f"arn:{partition}:dms:{ctx.region}:{ctx.account}:{kind}:"
        assert out[key].startswith(prefix) and len(out[key]) > len(prefix), (
            f"output {key} has shape {out[key][:len(prefix)]!r}, expected prefix {prefix!r}"
        )
    assert task["ReplicationTaskArn"].startswith(arn_prefix), (
        f"task ARN has shape {task['ReplicationTaskArn'][:len(arn_prefix)]!r}, "
        f"expected prefix {arn_prefix!r}"
    )
    assert out["TaskRef"] == out["TaskArn"] == task["ReplicationTaskArn"], (
        f"Ref, GetAtt ReplicationTaskArn and the listed task ARN differ: "
        f"{[out['TaskRef'] == task['ReplicationTaskArn'], out['TaskArn'] == task['ReplicationTaskArn']]!r}"
    )
    got = {k: task.get(k) for k in ("ReplicationTaskIdentifier", "MigrationType",
                                    "ReplicationInstanceArn", "SourceEndpointArn",
                                    "TargetEndpointArn")}
    want = {"ReplicationTaskIdentifier": names["task"], "MigrationType": "full-load",
            "ReplicationInstanceArn": out["InstanceRef"], "SourceEndpointArn": out["SourceRef"],
            "TargetEndpointArn": out["TargetRef"]}
    assert got == want, f"task reads {got!r}, expected {want!r}"
    assert json.loads(task["TableMappings"]) == _mappings("orders"), (
        f"task mappings {task['TableMappings']!r}"
    )
    task_tags = _own_tags(dms, task["ReplicationTaskArn"])
    assert task_tags == {"sim2real": base, "sim2real-task": "first"}, f"task tags {task_tags!r}"
    endpoint_keys = ("EndpointIdentifier", "EndpointType", "EngineName", "ServerName", "Port",
                     "DatabaseName", "Username")
    endpoints = {e["EndpointArn"]: {k: e.get(k) for k in endpoint_keys} for e in paginate(
        dms, "describe_endpoints", "Endpoints",
        Filters=[{"Name": "endpoint-arn", "Values": [out["SourceRef"], out["TargetRef"]]}])}
    want_endpoints = {
        out["SourceRef"]: {"EndpointIdentifier": names["source"], "EndpointType": "SOURCE",
                           "EngineName": "mysql", "ServerName": "orders-source.example.com",
                           "Port": 3306, "DatabaseName": None, "Username": "migrator"},
        out["TargetRef"]: {"EndpointIdentifier": names["target"], "EndpointType": "TARGET",
                           "EngineName": "postgres", "ServerName": "orders-target.example.com",
                           "Port": 5432, "DatabaseName": "warehouse", "Username": "migrator"},
    }
    assert endpoints == want_endpoints, (
        f"the task's endpoints read {sorted(endpoints.values(), key=repr)!r}, "
        f"expected {sorted(want_endpoints.values(), key=repr)!r}"
    )
    instances = paginate(dms, "describe_replication_instances", "ReplicationInstances",
                         Filters=[{"Name": "replication-instance-arn",
                                   "Values": [out["InstanceRef"]]}])
    assert len(instances) == 1, f"{len(instances)} replication instances match the instance Ref"
    instance = instances[0]
    got_instance = {
        "ReplicationInstanceIdentifier": instance.get("ReplicationInstanceIdentifier"),
        "ReplicationInstanceClass": instance.get("ReplicationInstanceClass"),
        "AllocatedStorage": instance.get("AllocatedStorage"),
        "MultiAZ": instance.get("MultiAZ"),
        "PubliclyAccessible": instance.get("PubliclyAccessible"),
        "SubnetGroup": instance.get("ReplicationSubnetGroup", {}).get(
            "ReplicationSubnetGroupIdentifier"),
    }
    want_instance = {"ReplicationInstanceIdentifier": names["instance"],
                     "ReplicationInstanceClass": _INSTANCE_CLASS, "AllocatedStorage": 50,
                     "MultiAZ": False, "PubliclyAccessible": False, "SubnetGroup": names["group"]}
    assert got_instance == want_instance, (
        f"replication instance reads {got_instance!r}, expected {want_instance!r}"
    )

    # An in-place update: new mappings and tag, the same task (same ARN) afterwards.
    cf.update_stack(StackName=stack_id, Parameters=[password],
                    TemplateBody=_template(names, _mappings("orders", "invoices"), "second"))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", (
        f"mapping update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after = until(lambda: _tasks_named(dms, names["task"]),
                  lambda rows: len(rows) == 1 and rows[0]["Status"] == "ready"
                  and json.loads(rows[0]["TableMappings"]) == _mappings("orders", "invoices"),
                  300.0)
    assert after[0]["ReplicationTaskArn"] == task["ReplicationTaskArn"], (
        "the mapping update replaced the task instead of modifying it"
    )
    assert stack_outputs(cf, stack_id)["TaskRef"] == task["ReplicationTaskArn"], (
        "Ref changed across an in-place update"
    )
    updated_tags = until(lambda: _own_tags(dms, task["ReplicationTaskArn"]),
                         lambda t: t.get("sim2real-task") == "second", 120.0)
    assert updated_tags == {"sim2real": base, "sim2real-task": "second"}, (
        f"task tags after update {updated_tags!r}"
    )

    task_arn = task["ReplicationTaskArn"]
    delete_stack(cf, stack_id)
    read = lambda: dms.describe_replication_tasks(  # noqa: E731
        Filters=[{"Name": "replication-task-arn", "Values": [task_arn]}])
    until_raises(read, 300.0)
    expect_error(read, *_TASK_GONE)
    # The deleted task refuses a change and a tag read too, not only a describe.
    expect_error(lambda: dms.modify_replication_task(
        ReplicationTaskArn=task_arn, TableMappings=json.dumps(_mappings("orders"))),
        "ResourceNotFoundFault", _TASK_GONE_ON_MODIFY.format(arn=task_arn))
    expect_error(lambda: dms.list_tags_for_resource(ResourceArn=task_arn),
                 "ResourceNotFoundFault", _TASK_GONE_ON_TAGS.format(arn=task_arn))

    # The instance's interfaces leave the VPC before its subnets and role are torn down.
    until(lambda: _vpc_interfaces(ec2, vpc_id), lambda rows: rows == [], 600.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
