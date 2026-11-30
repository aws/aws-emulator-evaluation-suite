"""cfn-rds-db-cluster-in-place-tag-update-retained-replacement-keeps-cluster-then-not-found."""

from __future__ import annotations

import json
import secrets
import time

import psycopg
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-rds-db-cluster-in-place-tag-update-retained-replacement-keeps-cluster-then-not-found"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2", "rds"]

#: A cluster and its writer take minutes to create or replace; the cap only stops a hung poll.
_STACK_CAP_S = 3000.0
#: Every teardown shares one deadline, set by the first to run, inside the suite's cleanup budget.
_TEARDOWN_S = 1700.0
_GONE_CAP_S = 300.0
#: A just-available endpoint can refuse sessions briefly; a modify settles within minutes.
_CONNECT_CAP_S = 300.0
_PROPAGATE_CAP_S = 300.0
_POLL_S = 2.0
_REPLACING = (
    "Requested update requires the creation of a new physical resource; hence creating one."
)

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_ENGINE = "aurora-postgresql"
_DB = "sim2real"
_USER = "sim2real"
_PORT = 5432
_TABLE = "sim2real_kept"

#: RDS's refusals of a cluster and of an instance that no longer exist.
_CLUSTER_NOT_FOUND_CODE = "DBClusterNotFoundFault"
_INSTANCE_NOT_FOUND_CODE = "DBInstanceNotFound"


def _template(
    cluster_id: str, writer_id: str, subnet_group: str, sg_id: str, *, step: str, copy_tags: bool
):
    """An Aurora PostgreSQL Serverless v2 cluster at minimum capacity and its one writer."""
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Parameters": {"AdminPassword": {"Type": "String", "NoEcho": True}},
            "Resources": {
                "Cluster": {
                    "Type": "AWS::RDS::DBCluster",
                    # DBClusterIdentifier is create-only, so changing it replaces the cluster.
                    "DeletionPolicy": "Delete",
                    "UpdateReplacePolicy": "Retain",
                    "Properties": {
                        "DBClusterIdentifier": cluster_id,
                        "Engine": _ENGINE,
                        "DatabaseName": _DB,
                        "MasterUsername": _USER,
                        "MasterUserPassword": {"Ref": "AdminPassword"},
                        "DBSubnetGroupName": subnet_group,
                        "VpcSecurityGroupIds": [sg_id],
                        "ServerlessV2ScalingConfiguration": {"MinCapacity": 0.5, "MaxCapacity": 1},
                        "BackupRetentionPeriod": 1,
                        "DeleteAutomatedBackups": True,
                        "DeletionProtection": False,
                        "CopyTagsToSnapshot": copy_tags,
                        "Tags": [{"Key": "sim2real-step", "Value": step}],
                    },
                },
                "Writer": {
                    "Type": "AWS::RDS::DBInstance",
                    # A new cluster replaces its writer; the old writer is deleted.
                    "DeletionPolicy": "Delete",
                    "UpdateReplacePolicy": "Delete",
                    "Properties": {
                        "DBInstanceIdentifier": writer_id,
                        "DBClusterIdentifier": {"Ref": "Cluster"},
                        "Engine": _ENGINE,
                        "DBInstanceClass": "db.serverless",
                        "PubliclyAccessible": False,
                    },
                },
            },
            "Outputs": {
                "Ref": {"Value": {"Ref": "Cluster"}},
                "Arn": {"Value": {"Fn::GetAtt": ["Cluster", "DBClusterArn"]}},
                "Address": {"Value": {"Fn::GetAtt": ["Cluster", "Endpoint.Address"]}},
                "ReadAddress": {"Value": {"Fn::GetAtt": ["Cluster", "ReadEndpoint.Address"]}},
                "Port": {"Value": {"Fn::GetAtt": ["Cluster", "Endpoint.Port"]}},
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
    """A CloudFormation Aurora cluster reads back as templated, serves SQL and survives replacement.

    A tag and CopyTagsToSnapshot change keeps it; a DBClusterIdentifier change under Retain keeps
    the old cluster beside a new, empty one and deletes the old writer; delete: not found.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-rds-dbcluster.html
    """
    cfn = ctx.client("cloudformation")
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    password = "S2r" + secrets.token_urlsafe(18)
    first = ctx.unique_name("sim2real-cfnaur-a-")
    second = ctx.unique_name("sim2real-cfnaur-b-")
    writer_1 = ctx.unique_name("sim2real-cfnaur-w1-")
    writer_2 = ctx.unique_name("sim2real-cfnaur-w2-")
    stack_name = ctx.unique_name("sim2real-cfnaur-stack-")
    ref = {"stack": stack_name}
    teardown: dict = {}

    sg_id = _open_sg(ctx, ec2, teardown)
    subnet_group = _db_subnet_group(ctx, rds, teardown)
    ctx.on_cleanup(lambda: _teardown_stack(cfn, ref, teardown))

    def want(cluster_id, writers, step, copy_tags):
        return _want_cluster(
            cluster_id, writers, subnet_group, sg_id, stack_name, ref["stack"], step, copy_tags
        )

    # ---- 1. create: CloudFormation's view, RDS's view, and SQL through the cluster endpoint
    ref["stack"] = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_template(
            first, writer_1, subnet_group, sg_id, step="create", copy_tags=False
        ),
        Parameters=[{"ParameterKey": "AdminPassword", "ParameterValue": password}],
        Tags=_TAGS,
    )["StackId"]
    stack = _settle(ctx, cfn, ref["stack"])
    _expect(cfn, stack, "CREATE_COMPLETE")
    assert _physical_ids(cfn, ref["stack"]) == {"Cluster": first, "Writer": writer_1}, (
        f"the physical ids must be the identifiers {first!r} and {writer_1!r}"
    )
    got = _assert_cluster(ctx, rds, first, want(first, [writer_1], "create", False))
    _assert_writer(ctx, rds, writer_1, first, stack_name, ref["stack"])
    _assert_outputs(stack, got)
    marker = ctx.unique_name("row-")
    _sql(ctx, got, password, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, note TEXT NOT NULL)")
    _sql(ctx, got, password, f"INSERT INTO {_TABLE} (id, note) VALUES (1, '{marker}')")
    rows = _sql(ctx, got, password, f"SELECT id, note FROM {_TABLE}")
    assert rows == [(1, marker)], f"SELECT on {first} returned {rows!r}"

    # ---- 2. in-place: a new tag value and CopyTagsToSnapshot, the same cluster
    seen = {e["EventId"] for e in _events(cfn, ref["stack"])}
    cfn.update_stack(
        StackName=ref["stack"],
        TemplateBody=_template(
            first, writer_1, subnet_group, sg_id, step="in-place", copy_tags=True
        ),
        Parameters=[{"ParameterKey": "AdminPassword", "UsePreviousValue": True}],
        Tags=_TAGS,
    )
    _expect(cfn, _settle(ctx, cfn, ref["stack"]), "UPDATE_COMPLETE")
    assert _physical_ids(cfn, ref["stack"]) == {"Cluster": first, "Writer": writer_1}, (
        "an in-place update keeps the cluster and its writer"
    )
    _assert_in_place(_rows(_events(cfn, ref["stack"]), seen, "Cluster"), first, "Cluster")
    old = _assert_cluster(ctx, rds, first, want(first, [writer_1], "in-place", True))
    assert old["ClusterCreateTime"] == got["ClusterCreateTime"], (
        f"an in-place update keeps the cluster: ClusterCreateTime moved from "
        f"{got['ClusterCreateTime']!r} to {old['ClusterCreateTime']!r}"
    )

    # ---- 3. replacement under UpdateReplacePolicy Retain: a new cluster, the old one kept
    # The retained cluster outlives the stack, so its teardown is registered first.
    ctx.on_cleanup(lambda: _delete_cluster(rds, first, teardown))
    seen = {e["EventId"] for e in _events(cfn, ref["stack"])}
    cfn.update_stack(
        StackName=ref["stack"],
        TemplateBody=_template(
            second, writer_2, subnet_group, sg_id, step="in-place", copy_tags=True
        ),
        Parameters=[{"ParameterKey": "AdminPassword", "UsePreviousValue": True}],
        Tags=_TAGS,
    )
    stack = _settle(ctx, cfn, ref["stack"])
    _expect(cfn, stack, "UPDATE_COMPLETE")
    assert _physical_ids(cfn, ref["stack"]) == {"Cluster": second, "Writer": writer_2}, (
        f"the replacements' physical ids must be the new identifiers {second!r}, {writer_2!r}"
    )
    events = _events(cfn, ref["stack"])
    _assert_replaced_and_retained(_rows(events, seen, "Cluster"), first, second, "Cluster")
    old_writer = [
        (status, pid)
        for status, _, pid in _rows(events, seen, "Writer")
        if status.startswith("DELETE_")
    ]
    assert old_writer == [("DELETE_IN_PROGRESS", writer_1), ("DELETE_COMPLETE", writer_1)], (
        f"UpdateReplacePolicy Delete must delete the replaced writer {writer_1!r}, its delete "
        f"events were {old_writer!r}"
    )
    new = _assert_cluster(ctx, rds, second, want(second, [writer_2], "in-place", True))
    _assert_writer(ctx, rds, writer_2, second, stack_name, ref["stack"])
    _assert_outputs(stack, new)
    got = _wait_error(
        ctx,
        lambda: rds.describe_db_instances(DBInstanceIdentifier=writer_1),
        _INSTANCE_NOT_FOUND_CODE,
        f"writer {writer_1}",
    )
    assert got == (_INSTANCE_NOT_FOUND_CODE, f"DBInstance {writer_1} not found."), (
        f"DescribeDBInstances of the replaced writer answered {got!r}"
    )
    _assert_cluster(ctx, rds, first, want(first, [], "in-place", True))
    rows = _sql(ctx, new, password, f"SELECT to_regclass('public.{_TABLE}') IS NULL")
    assert rows == [(True,)], (
        f"the replacement {second} is a new, empty cluster, yet {_TABLE} exists there"
    )

    # ---- 4. delete: RDS no longer knows the stack's cluster or its writer
    # The retained cluster is deleted first, without waiting; its teardown sees it gone.
    rds.delete_db_cluster(
        DBClusterIdentifier=first, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
    )
    _delete_stack(ctx, cfn, ref["stack"])
    got = _wait_error(
        ctx,
        lambda: rds.describe_db_clusters(DBClusterIdentifier=second),
        _CLUSTER_NOT_FOUND_CODE,
        f"cluster {second}",
    )
    not_found = (_CLUSTER_NOT_FOUND_CODE, f"DBCluster {second} not found.")
    assert got == not_found, f"DescribeDBClusters after the stack delete answered {got!r}"
    got = _wait_error(
        ctx,
        lambda: rds.describe_db_instances(DBInstanceIdentifier=writer_2),
        _INSTANCE_NOT_FOUND_CODE,
        f"writer {writer_2}",
    )
    assert got == (_INSTANCE_NOT_FOUND_CODE, f"DBInstance {writer_2} not found."), (
        f"DescribeDBInstances after the stack delete answered {got!r}"
    )


def _stack_tags(stack_name, stack_id, logical_id, **extra) -> dict:
    return {
        "sim2real": CHECK,
        **extra,
        "aws:cloudformation:stack-name": stack_name,
        "aws:cloudformation:stack-id": stack_id,
        "aws:cloudformation:logical-id": logical_id,
    }


def _want_cluster(
    cluster_id, writers, subnet_group, sg_id, stack_name, stack_id, step, copy_tags
) -> dict:
    """The DescribeDBClusters projection the template defines."""
    return {
        "DBClusterIdentifier": cluster_id,
        "Status": "available",
        "Engine": _ENGINE,
        "EngineMode": "provisioned",
        "DatabaseName": _DB,
        "MasterUsername": _USER,
        "DBSubnetGroup": subnet_group,
        "VpcSecurityGroups": [(sg_id, "active")],
        "ServerlessV2ScalingConfiguration": (0.5, 1.0),
        "MultiAZ": False,
        "BackupRetentionPeriod": 1,
        "DeletionProtection": False,
        "CopyTagsToSnapshot": copy_tags,
        "Members": [(w, True) for w in writers],
        "Tags": _stack_tags(stack_name, stack_id, "Cluster", **{"sim2real-step": step}),
    }


def _project(cluster: dict) -> dict:
    scaling = cluster.get("ServerlessV2ScalingConfiguration", {})
    return {
        "DBClusterIdentifier": cluster.get("DBClusterIdentifier"),
        "Status": cluster.get("Status"),
        "Engine": cluster.get("Engine"),
        "EngineMode": cluster.get("EngineMode"),
        "DatabaseName": cluster.get("DatabaseName"),
        "MasterUsername": cluster.get("MasterUsername"),
        "DBSubnetGroup": cluster.get("DBSubnetGroup"),
        "VpcSecurityGroups": [
            (g.get("VpcSecurityGroupId"), g.get("Status"))
            for g in cluster.get("VpcSecurityGroups", [])
        ],
        "ServerlessV2ScalingConfiguration": (
            scaling.get("MinCapacity"),
            scaling.get("MaxCapacity"),
        ),
        "MultiAZ": cluster.get("MultiAZ"),
        "BackupRetentionPeriod": cluster.get("BackupRetentionPeriod"),
        "DeletionProtection": cluster.get("DeletionProtection"),
        "CopyTagsToSnapshot": cluster.get("CopyTagsToSnapshot"),
        "Members": [
            (m.get("DBInstanceIdentifier"), m.get("IsClusterWriter"))
            for m in cluster.get("DBClusterMembers", [])
        ],
        "Tags": {t["Key"]: t["Value"] for t in cluster.get("TagList", [])},
    }


def _assert_cluster(ctx, rds, cluster_id: str, want: dict) -> dict:
    """DescribeDBClusters reports the template's settings exactly; return the cluster.

    The read is polled: a modification settles, and tags and membership reach the read after
    the stack does.
    """
    timeout = _budget_s(ctx, _PROPAGATE_CAP_S)
    deadline = time.monotonic() + timeout
    while True:
        cluster = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
        got = _project(cluster)
        if got == want:
            return cluster
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended with {cluster_id} at {got!r}, not {want!r}")
            raise AssertionError(f"DescribeDBClusters {cluster_id}: {got!r}, expected {want!r}")
        time.sleep(_POLL_S)


def _assert_writer(ctx, rds, writer_id, cluster_id, stack_name, stack_id) -> None:
    """DescribeDBInstances reports the writer as a private Serverless v2 member of the cluster."""
    want = {
        "DBInstanceIdentifier": writer_id,
        "DBInstanceStatus": "available",
        "Engine": _ENGINE,
        "DBInstanceClass": "db.serverless",
        "DBClusterIdentifier": cluster_id,
        "PubliclyAccessible": False,
        "Tags": _stack_tags(stack_name, stack_id, "Writer"),
    }
    timeout = _budget_s(ctx, _PROPAGATE_CAP_S)
    deadline = time.monotonic() + timeout
    while True:
        inst = rds.describe_db_instances(DBInstanceIdentifier=writer_id)["DBInstances"][0]
        got = {k: inst.get(k) for k in want if k != "Tags"}
        got["Tags"] = {t["Key"]: t["Value"] for t in inst.get("TagList", [])}
        if got == want:
            return
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended with {writer_id} at {got!r}, not {want!r}")
            raise AssertionError(f"DescribeDBInstances {writer_id}: {got!r}, expected {want!r}")
        time.sleep(_POLL_S)


def _assert_outputs(stack: dict, cluster: dict) -> None:
    """Ref and GetAtt outputs are RDS's own identifier, ARN, endpoints and port."""
    want = {
        "Ref": cluster["DBClusterIdentifier"],
        "Arn": cluster["DBClusterArn"],
        "Address": cluster["Endpoint"],
        "ReadAddress": cluster["ReaderEndpoint"],
        "Port": str(cluster["Port"]),
    }
    assert _outputs(stack) == want, f"stack outputs {_outputs(stack)!r}, expected {want!r}"


def _sql(ctx, cluster: dict, password: str, statement: str) -> list[tuple]:
    """Run one statement on a fresh session to the cluster (writer) endpoint; return its rows.

    The connection is retried: a just-available endpoint refuses sessions briefly. TLS is
    required and the server identity is not verified (docs/CONTRACT.md, Artifact TLS).
    """
    host, port = ctx.endpoint_host(cluster["Endpoint"], int(cluster["Port"]))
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
        GroupName=ctx.unique_name("sim2real-cfnaur-sg-"),
        Description="sim2real CloudFormation Aurora cluster",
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
    name = ctx.unique_name("sim2real-cfnaur-dbsg-")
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
        DBSubnetGroupDescription="sim2real CloudFormation Aurora cluster",
        SubnetIds=ctx.network().private_subnet_ids,
        Tags=_TAGS,
    )
    return name


def _delete_cluster(rds, cluster_id: str, teardown: dict) -> None:
    """Start deleting any member left in the cluster, then delete the cluster, no final snapshot.

    Member deletes are not waited for: the cluster delete retries while they run, and the
    groups' teardowns wait for the cluster to go.
    """
    try:
        cluster = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _CLUSTER_NOT_FOUND_CODE:
            return
        raise
    for member in cluster.get("DBClusterMembers", []):
        try:
            rds.delete_db_instance(
                DBInstanceIdentifier=member["DBInstanceIdentifier"], SkipFinalSnapshot=True
            )
        except ClientError as exc:
            # Already deleting or already gone: either way the cluster delete waits it out.
            if exc.response["Error"]["Code"] not in (
                "InvalidDBInstanceState",
                _INSTANCE_NOT_FOUND_CODE,
            ):
                raise
    _delete_when_released(
        lambda: rds.delete_db_cluster(
            DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        ),
        ("InvalidDBClusterStateFault",),
        (_CLUSTER_NOT_FOUND_CODE,),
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
