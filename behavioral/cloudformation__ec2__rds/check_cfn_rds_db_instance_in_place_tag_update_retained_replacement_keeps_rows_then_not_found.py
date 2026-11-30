"""cfn-rds-db-instance-in-place-tag-update-retained-replacement-keeps-rows-then-not-found."""

from __future__ import annotations

import json
import secrets
import time

import psycopg
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-rds-db-instance-in-place-tag-update-retained-replacement-keeps-rows-then-not-found"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2", "rds"]

#: An instance create or replacement takes minutes; the cap only stops a hung poll.
_STACK_CAP_S = 2400.0
#: Every teardown shares one deadline, set by the first to run, inside the suite's cleanup budget.
_TEARDOWN_S = 1700.0
_GONE_CAP_S = 120.0
#: A just-available endpoint can refuse sessions briefly; a modify settles within minutes.
_CONNECT_CAP_S = 300.0
_PROPAGATE_CAP_S = 300.0
_POLL_S = 2.0
_REPLACING = (
    "Requested update requires the creation of a new physical resource; hence creating one."
)

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_DB = "sim2real"
_USER = "sim2real"
_PORT = 5432
_TABLE = "sim2real_kept"

#: RDS's refusal of an instance that no longer exists.
_NOT_FOUND_CODE = "DBInstanceNotFound"


def _template(instance_id: str, subnet_group: str, sg_id: str, *, step: str, copy_tags: bool):
    """One PostgreSQL instance: smallest class, single-AZ, private, no automated backups."""
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Parameters": {"AdminPassword": {"Type": "String", "NoEcho": True}},
            "Resources": {
                "Database": {
                    "Type": "AWS::RDS::DBInstance",
                    # DBInstanceIdentifier is create-only, so changing it replaces the instance.
                    "DeletionPolicy": "Delete",
                    "UpdateReplacePolicy": "Retain",
                    "Properties": {
                        "DBInstanceIdentifier": instance_id,
                        "Engine": "postgres",
                        "DBInstanceClass": "db.t4g.micro",
                        "AllocatedStorage": "20",
                        "StorageType": "gp3",
                        "DBName": _DB,
                        "MasterUsername": _USER,
                        "MasterUserPassword": {"Ref": "AdminPassword"},
                        "DBSubnetGroupName": subnet_group,
                        "VPCSecurityGroups": [sg_id],
                        "PubliclyAccessible": False,
                        "MultiAZ": False,
                        "BackupRetentionPeriod": 0,
                        "DeleteAutomatedBackups": True,
                        "DeletionProtection": False,
                        "CopyTagsToSnapshot": copy_tags,
                        "Tags": [{"Key": "sim2real-step", "Value": step}],
                    },
                },
            },
            "Outputs": {
                "Ref": {"Value": {"Ref": "Database"}},
                "Arn": {"Value": {"Fn::GetAtt": ["Database", "DBInstanceArn"]}},
                "Address": {"Value": {"Fn::GetAtt": ["Database", "Endpoint.Address"]}},
                "Port": {"Value": {"Fn::GetAtt": ["Database", "Endpoint.Port"]}},
            },
        }
    )


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:representation",
    "dp:native",
    "net:private",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A CloudFormation DB instance reads back as templated, serves SQL and survives replacement.

    A tag and CopyTagsToSnapshot change keeps it; a DBInstanceIdentifier change under Retain keeps
    the old instance and its rows beside a new, empty one; delete: DBInstanceNotFound.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-rds-dbinstance.html
    """
    cfn = ctx.client("cloudformation")
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    password = "S2r" + secrets.token_urlsafe(18)
    first = ctx.unique_name("sim2real-cfndb-a-")
    second = ctx.unique_name("sim2real-cfndb-b-")
    stack_name = ctx.unique_name("sim2real-cfndb-stack-")
    ref = {"stack": stack_name}
    teardown: dict = {}

    sg_id = _open_sg(ctx, ec2, teardown)
    subnet_group = _db_subnet_group(ctx, rds, teardown)
    ctx.on_cleanup(lambda: _teardown_stack(cfn, ref, teardown))

    # ---- 1. create: CloudFormation's view, RDS's view, and SQL on the instance
    ref["stack"] = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_template(first, subnet_group, sg_id, step="create", copy_tags=False),
        Parameters=[{"ParameterKey": "AdminPassword", "ParameterValue": password}],
        Tags=_TAGS,
    )["StackId"]
    stack = _settle(ctx, cfn, ref["stack"])
    _expect(cfn, stack, "CREATE_COMPLETE")
    assert _physical_ids(cfn, ref["stack"]) == {"Database": first}, (
        f"the instance's physical id must be its DBInstanceIdentifier {first!r}"
    )
    want = _want(first, subnet_group, sg_id, stack_name, ref["stack"], "create", False)
    got = _assert_instance(ctx, rds, first, want)
    _assert_outputs(stack, got)
    marker = ctx.unique_name("row-")
    _sql(ctx, got, password, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, note TEXT NOT NULL)")
    _sql(ctx, got, password, f"INSERT INTO {_TABLE} (id, note) VALUES (1, '{marker}')")
    rows = _sql(ctx, got, password, f"SELECT id, note FROM {_TABLE}")
    assert rows == [(1, marker)], f"SELECT on {first} returned {rows!r}"

    # ---- 2. in-place: a new tag value and CopyTagsToSnapshot, the same instance
    seen = {e["EventId"] for e in _events(cfn, ref["stack"])}
    cfn.update_stack(
        StackName=ref["stack"],
        TemplateBody=_template(first, subnet_group, sg_id, step="in-place", copy_tags=True),
        Parameters=[{"ParameterKey": "AdminPassword", "UsePreviousValue": True}],
        Tags=_TAGS,
    )
    _expect(cfn, _settle(ctx, cfn, ref["stack"]), "UPDATE_COMPLETE")
    assert _physical_ids(cfn, ref["stack"]) == {"Database": first}, (
        "an in-place update keeps the instance"
    )
    _assert_in_place(_rows(_events(cfn, ref["stack"]), seen, "Database"), first, "Database")
    want = _want(first, subnet_group, sg_id, stack_name, ref["stack"], "in-place", True)
    old = _assert_instance(ctx, rds, first, want)
    assert old["InstanceCreateTime"] == got["InstanceCreateTime"], (
        f"an in-place update keeps the instance: InstanceCreateTime moved from "
        f"{got['InstanceCreateTime']!r} to {old['InstanceCreateTime']!r}"
    )

    # ---- 3. replacement under UpdateReplacePolicy Retain: a new instance, the old one kept
    # The retained instance outlives the stack, so its teardown is registered first.
    ctx.on_cleanup(lambda: _delete_instance(rds, first, teardown))
    seen = {e["EventId"] for e in _events(cfn, ref["stack"])}
    cfn.update_stack(
        StackName=ref["stack"],
        TemplateBody=_template(second, subnet_group, sg_id, step="in-place", copy_tags=True),
        Parameters=[{"ParameterKey": "AdminPassword", "UsePreviousValue": True}],
        Tags=_TAGS,
    )
    stack = _settle(ctx, cfn, ref["stack"])
    _expect(cfn, stack, "UPDATE_COMPLETE")
    assert _physical_ids(cfn, ref["stack"]) == {"Database": second}, (
        f"the replacement's physical id must be the new DBInstanceIdentifier {second!r}"
    )
    _assert_replaced_and_retained(
        _rows(_events(cfn, ref["stack"]), seen, "Database"), first, second, "Database"
    )
    new = _assert_instance(
        ctx,
        rds,
        second,
        _want(second, subnet_group, sg_id, stack_name, ref["stack"], "in-place", True),
    )
    _assert_outputs(stack, new)
    _assert_instance(ctx, rds, first, want)
    rows = _sql(ctx, old, password, f"SELECT id, note FROM {_TABLE}")
    assert rows == [(1, marker)], f"the retained instance {first} must keep its row, got {rows!r}"
    rows = _sql(ctx, new, password, f"SELECT to_regclass('public.{_TABLE}') IS NULL")
    assert rows == [(True,)], (
        f"the replacement {second} is a new, empty database, yet {_TABLE} exists there"
    )

    # ---- 4. delete: RDS no longer knows the stack's instance
    # The retained instance is deleted first, without waiting; its teardown sees it gone.
    rds.delete_db_instance(
        DBInstanceIdentifier=first, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
    )
    _delete_stack(ctx, cfn, ref["stack"])
    got = _wait_error(
        ctx,
        lambda: rds.describe_db_instances(DBInstanceIdentifier=second),
        _NOT_FOUND_CODE,
        f"instance {second}",
    )
    not_found = (_NOT_FOUND_CODE, f"DBInstance {second} not found.")
    assert got == not_found, f"DescribeDBInstances after the stack delete answered {got!r}"


def _want(instance_id, subnet_group, sg_id, stack_name, stack_id, step, copy_tags) -> dict:
    """The DescribeDBInstances projection the template defines."""
    return {
        "DBInstanceIdentifier": instance_id,
        "DBInstanceStatus": "available",
        "Engine": "postgres",
        "DBInstanceClass": "db.t4g.micro",
        "AllocatedStorage": 20,
        "StorageType": "gp3",
        "DBName": _DB,
        "MasterUsername": _USER,
        "PubliclyAccessible": False,
        "MultiAZ": False,
        "BackupRetentionPeriod": 0,
        "DeletionProtection": False,
        "CopyTagsToSnapshot": copy_tags,
        "DBSubnetGroupName": subnet_group,
        "VpcSecurityGroups": [(sg_id, "active")],
        "Tags": {
            "sim2real": CHECK,
            "sim2real-step": step,
            "aws:cloudformation:stack-name": stack_name,
            "aws:cloudformation:stack-id": stack_id,
            "aws:cloudformation:logical-id": "Database",
        },
    }


def _project(inst: dict) -> dict:
    return {
        "DBInstanceIdentifier": inst.get("DBInstanceIdentifier"),
        "DBInstanceStatus": inst.get("DBInstanceStatus"),
        "Engine": inst.get("Engine"),
        "DBInstanceClass": inst.get("DBInstanceClass"),
        "AllocatedStorage": inst.get("AllocatedStorage"),
        "StorageType": inst.get("StorageType"),
        "DBName": inst.get("DBName"),
        "MasterUsername": inst.get("MasterUsername"),
        "PubliclyAccessible": inst.get("PubliclyAccessible"),
        "MultiAZ": inst.get("MultiAZ"),
        "BackupRetentionPeriod": inst.get("BackupRetentionPeriod"),
        "DeletionProtection": inst.get("DeletionProtection"),
        "CopyTagsToSnapshot": inst.get("CopyTagsToSnapshot"),
        "DBSubnetGroupName": inst.get("DBSubnetGroup", {}).get("DBSubnetGroupName"),
        "VpcSecurityGroups": [
            (g.get("VpcSecurityGroupId"), g.get("Status"))
            for g in inst.get("VpcSecurityGroups", [])
        ],
        "Tags": {t["Key"]: t["Value"] for t in inst.get("TagList", [])},
    }


def _assert_instance(ctx, rds, instance_id: str, want: dict) -> dict:
    """DescribeDBInstances reports the template's settings exactly; return the instance.

    The read is polled: a modification settles and tags reach the read after the stack does.
    """
    timeout = _budget_s(ctx, _PROPAGATE_CAP_S)
    deadline = time.monotonic() + timeout
    while True:
        inst = rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0]
        got = _project(inst)
        if got == want:
            return inst
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended with {instance_id} at {got!r}, not {want!r}")
            raise AssertionError(f"DescribeDBInstances {instance_id}: {got!r}, expected {want!r}")
        time.sleep(_POLL_S)


def _assert_outputs(stack: dict, inst: dict) -> None:
    """Ref and GetAtt outputs are RDS's own identifier, ARN and endpoint."""
    want = {
        "Ref": inst["DBInstanceIdentifier"],
        "Arn": inst["DBInstanceArn"],
        "Address": inst["Endpoint"]["Address"],
        "Port": str(inst["Endpoint"]["Port"]),
    }
    assert _outputs(stack) == want, f"stack outputs {_outputs(stack)!r}, expected {want!r}"


def _sql(ctx, inst: dict, password: str, statement: str) -> list[tuple]:
    """Run one statement on a fresh session to the instance's endpoint; return its rows.

    The connection is retried: a just-available endpoint refuses sessions briefly. TLS is
    required and the server identity is not verified (docs/CONTRACT.md, Artifact TLS).
    """
    host, port = ctx.endpoint_host(inst["Endpoint"]["Address"], int(inst["Endpoint"]["Port"]))
    timeout = _budget_s(ctx, _CONNECT_CAP_S)
    deadline = time.monotonic() + timeout
    while True:
        try:
            conn = psycopg.connect(
                host=host,
                port=port,
                user=_USER,
                password=password,
                dbname=_DB,
                sslmode="require",
                connect_timeout=15,
                autocommit=True,
            )
            break
        except psycopg.OperationalError as exc:
            if time.monotonic() >= deadline:
                if _budget_spent(ctx):
                    raise TimeoutError(
                        f"run budget ended before {host}:{port} took a session"
                    ) from exc
                raise AssertionError(
                    f"no SQL session to {host}:{port} within {timeout:.0f}s: {exc!r}"
                ) from exc
            time.sleep(_POLL_S)
    try:
        with conn.cursor() as cur:
            cur.execute(statement)
            return [] if cur.description is None else [tuple(r) for r in cur.fetchall()]
    finally:
        conn.close()


def _open_sg(ctx, ec2, teardown: dict) -> str:
    """A security group in the run's network admitting only the in-VPC runner on the port."""
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-cfndb-sg-"),
        Description="sim2real CloudFormation DB instance",
        VpcId=ctx.network().vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(
        lambda: _delete_when_released(
            lambda: ec2.delete_security_group(GroupId=sg_id),
            ("DependencyViolation",),
            ("InvalidGroup.NotFound",),
            teardown,
        )
    )
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(_PORT)])
    return sg_id


def _db_subnet_group(ctx, rds, teardown: dict) -> str:
    """A DB subnet group over the run network's private subnets."""
    name = ctx.unique_name("sim2real-cfndb-dbsg-")
    ctx.on_cleanup(
        lambda: _delete_when_released(
            lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name),
            ("InvalidDBSubnetGroupStateFault",),
            ("DBSubnetGroupNotFoundFault",),
            teardown,
        )
    )
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real CloudFormation DB instance",
        SubnetIds=ctx.network().private_subnet_ids,
        Tags=_TAGS,
    )
    return name


def _delete_instance(rds, instance_id: str, teardown: dict) -> None:
    """Delete an instance with no final snapshot; the groups' teardowns wait for it to go."""
    _delete_when_released(
        lambda: rds.delete_db_instance(
            DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        ),
        ("InvalidDBInstanceState",),
        (_NOT_FOUND_CODE,),
        teardown,
    )


def _delete_when_released(delete, busy_codes, gone_codes, teardown: dict) -> None:
    """Delete, retrying while a deleting resource still uses it, up to the teardown deadline.

    Done on a gone code; other errors, and a busy code past the deadline, raise.
    """
    deadline = _teardown_deadline(teardown)
    while True:
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in busy_codes or time.monotonic() >= deadline:
                raise
        time.sleep(5.0)


def _teardown_deadline(teardown: dict) -> float:
    """The one deadline every teardown shares, fixed when the first of them asks for it."""
    return teardown.setdefault("deadline", time.monotonic() + _TEARDOWN_S)


# ===== helpers =====


def _budget_s(ctx, cap_s):
    """A wait's timeout: cap_s, bounded by the runner's remaining time less 5 s.

    The wait then fails with its own message.
    """
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = None if ctx is None else ctx.time_left()
    return left is not None and left <= 6.0


def _settle(ctx, cfn, stack_id: str, teardown: dict | None = None) -> dict:
    """Poll DescribeStacks by StackId until the stack leaves every *_IN_PROGRESS status.

    In a teardown (``ctx=None``) the wait runs to the shared teardown deadline.
    """
    if teardown is None:
        timeout = _budget_s(ctx, _STACK_CAP_S)
    else:
        timeout = max(1.0, _teardown_deadline(teardown) - time.monotonic())
    deadline = time.monotonic() + timeout
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended while {stack_id} was {stack['StackStatus']}")
            raise AssertionError(
                f"stack {stack_id} still {stack['StackStatus']!r} after {timeout:.0f}s"
            )
        time.sleep(_POLL_S)


def _expect(cfn, stack: dict, want: str) -> None:
    """The settled stack is in status *want*; otherwise name every failed resource event."""
    if stack["StackStatus"] == want:
        return
    failed = [
        (e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason"))
        for e in _events(cfn, stack["StackId"])
        if e["ResourceStatus"].endswith("_FAILED")
    ]
    raise AssertionError(
        f"stack ended {stack['StackStatus']!r} ({stack.get('StackStatusReason')!r}), expected "
        f"{want!r}; failed events: {failed!r}"
    )


def _events(cfn, stack_id: str) -> list[dict]:
    """Every stack event, oldest first."""
    events: list[dict] = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        events.extend(page["StackEvents"])
    return list(reversed(events))


def _rows(events: list[dict], seen: set[str], logical_id: str) -> list[tuple]:
    """(status, reason, physical id) of *logical_id*'s events not in *seen*, oldest first."""
    return [
        (e["ResourceStatus"], e.get("ResourceStatusReason"), e.get("PhysicalResourceId"))
        for e in events
        if e["EventId"] not in seen and e["LogicalResourceId"] == logical_id
    ]


def _assert_in_place(rows: list[tuple], physical_id: str, logical_id: str) -> None:
    """The resource's update events are an in-place update ending on *physical_id*.

    Repeated statuses collapse: a type may add an UPDATE_IN_PROGRESS row while it stabilizes.
    """
    statuses = [s for i, (s, _, _) in enumerate(rows) if i == 0 or rows[i - 1][0] != s]
    assert statuses == ["UPDATE_IN_PROGRESS", "UPDATE_COMPLETE"], (
        f"{logical_id} must update in place with no replacement, its events were {rows!r}"
    )
    assert not [r for r in rows if r[1] == _REPLACING or r[0].startswith(("CREATE_", "DELETE_"))], (
        f"{logical_id} must not be created, deleted or replaced, its events were {rows!r}"
    )
    assert rows[-1][0] == "UPDATE_COMPLETE" and rows[-1][2] == physical_id, (
        f"{logical_id} must complete its update on {physical_id!r}, its events were {rows!r}"
    )


def _assert_replaced_and_retained(rows: list[tuple], old_id: str, new_id: str, logical_id: str):
    """The resource's events replace *old_id* with *new_id* and skip deleting *old_id*."""
    statuses = [(status, reason) for status, reason, _ in rows]
    assert ("UPDATE_IN_PROGRESS", _REPLACING) in statuses, (
        f"{logical_id} must announce its replacement, its events were {rows!r}"
    )
    assert ("UPDATE_COMPLETE", new_id) in [(s, pid) for s, _, pid in rows], (
        f"{logical_id} must complete as the new physical id {new_id!r}, its events were {rows!r}"
    )
    old_rows = [(status, pid) for status, _, pid in rows if status.startswith("DELETE_")]
    assert old_rows == [("DELETE_SKIPPED", old_id)], (
        f"UpdateReplacePolicy Retain must skip deleting the replaced {old_id!r}, the delete events "
        f"of {logical_id} were {old_rows!r}"
    )


def _physical_ids(cfn, stack_id: str) -> dict[str, str]:
    """Logical id -> physical id of every resource in the stack."""
    return {
        r["LogicalResourceId"]: r["PhysicalResourceId"]
        for r in cfn.describe_stack_resources(StackName=stack_id)["StackResources"]
    }


def _outputs(stack: dict) -> dict[str, str]:
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _wait_error(ctx, fn, code: str, what: str):
    """Poll ``fn`` until it raises *code* (a delete can lag DELETE_COMPLETE); (code, message)."""
    timeout = _budget_s(ctx, _GONE_CAP_S)
    deadline = time.monotonic() + timeout
    last = "never read"
    while True:
        try:
            last = fn()
        except ClientError as exc:
            err = exc.response.get("Error", {})
            if err.get("Code") == code:
                return err.get("Code"), err.get("Message")
            raise
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended while {what} still answered")
            raise AssertionError(f"{what} still answered after {timeout:.0f}s: {last!r}")
        time.sleep(_POLL_S)


def _delete_stack(ctx, cfn, stack_id: str, teardown: dict | None = None) -> None:
    """Delete the stack by StackId and wait for DELETE_COMPLETE; raises on any other end."""
    cfn.delete_stack(StackName=stack_id)
    _expect(cfn, _settle(ctx, cfn, stack_id, teardown), "DELETE_COMPLETE")


def _teardown_stack(cfn, ref: dict, teardown: dict) -> None:
    """Teardown by the StackId once known, else by name; a stack that never existed is done.

    Its waits run to the shared teardown deadline, not the body's.
    """
    try:
        stack = cfn.describe_stacks(StackName=ref["stack"])["Stacks"][0]
    except ClientError as exc:
        if exc.response["Error"]["Message"] == f"Stack with id {ref['stack']} does not exist":
            return
        raise
    if stack["StackStatus"] == "DELETE_COMPLETE":
        return
    if stack["StackStatus"].endswith("_IN_PROGRESS"):
        stack = _settle(None, cfn, stack["StackId"], teardown)
    _delete_stack(None, cfn, stack["StackId"], teardown)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
