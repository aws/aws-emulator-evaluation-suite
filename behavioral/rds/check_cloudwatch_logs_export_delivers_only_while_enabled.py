"""cloudwatch-logs-export-delivers-only-while-enabled."""

from __future__ import annotations

import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudwatch-logs-export-delivers-only-while-enabled"
GROUP = "logging"
SERVICES = ["rds"]

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_LOG_TYPE = "postgresql"
#: Bounds on the absence window, which is 3x the delivery latency measured in this run: a shorter
#: window would score a correct but slower target as having blocked delivery.
_ABSENCE_FLOOR_S = 180.0
_ABSENCE_CEILING_S = 480.0
_DELIVERY_BUDGET_S = 900
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "cwlogs-export-delivery"},
]
_DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"


# ===== helpers =====
def _poll_until(probe, pred, *, timeout_s, interval_s, description, ctx=None):
    """Poll probe() until pred(value); RAISE on the deadline (capped by ctx's remaining time)."""
    left = ctx.time_left() if ctx is not None else None
    if left is not None:
        timeout_s = max(1.0, min(timeout_s, left - 10.0))
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if pred(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{description} was not observed within {timeout_s}s; last saw {last!r}"
            )
        time.sleep(interval_s)


_BUSY_CODES = (
    "DependencyViolation", "InvalidDBInstanceState", "InvalidDBClusterStateFault",
    "InvalidDBSubnetGroupStateFault", "InvalidDBParameterGroupState", "OperationAbortedException",
)


def _retry_delete(fn, *tolerated_codes, timeout_s=900, interval_s=2, what=""):
    """Delete; the tolerated not-found codes count as deleted, a refusal while a dependency is
    still being released is retried to the deadline, and every other error raises."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in tolerated_codes:
                return
            if code not in _BUSY_CODES or time.monotonic() >= deadline:
                raise RuntimeError(f"{what or fn!r} not deleted: {code!r}") from exc
        time.sleep(interval_s)


def _network(ctx, port):
    """A security group admitting TCP *port* only from inside the run's network, and a DB subnet
    group in that network."""
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    network = ctx.network()

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS data-plane connectivity",
        VpcId=network.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(
        lambda: _retry_delete(
            lambda: _delete_net(ec2, "delete_security_group", GroupId=sg_id),
            "InvalidGroup.NotFound",
            what=f"security group {sg_id}",
        )
    )
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(port)],
    )

    group_name = ctx.unique_name("sim2real-behav-subnets-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group_name,
        DBSubnetGroupDescription="sim2real RDS data-plane subnets",
        SubnetIds=network.private_subnet_ids,
        Tags=_TAGS,
    )
    ctx.on_cleanup(
        lambda: _retry_delete(
            lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group_name),
            "DBSubnetGroupNotFoundFault",
            what=f"db subnet group {group_name}",
        )
    )
    return group_name, sg_id


def _instance(rds, inst_id):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _delete_instance(rds, inst_id):
    _retry_delete(
        lambda: rds.delete_db_instance(
            DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        ),
        "DBInstanceNotFound",
        what=f"db instance {inst_id}",
    )
    _poll_until(
        lambda: _instance(rds, inst_id),
        lambda i: i is None,
        timeout_s=1800,
        interval_s=20,
        description=f"db instance {inst_id} disappearing so its VPC can be torn down",
    )


def _wait_available(ctx, rds, inst_id, *, timeout_s=1800):
    return _poll_until(
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=timeout_s,
        interval_s=2,
        description=f"db instance {inst_id} returning to 'available'",
        ctx=ctx,
    )


def _default_engine_version(rds, engine):
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get(
        "DBEngineVersions", []
    )
    assert versions, f"no default {engine!r} engine version is orderable in {rds.meta.region_name}"
    return versions[0]


def _orderable_class(rds, engine, version):
    classes = set()
    for page in rds.get_paginator("describe_orderable_db_instance_options").paginate(
        Engine=engine, EngineVersion=version
    ):
        for opt in page.get("OrderableDBInstanceOptions", []):
            classes.add(opt["DBInstanceClass"])
    for want in ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small"):
        if want in classes:
            return want
    raise AssertionError(
        f"no small orderable instance class for {engine} {version}; offered {sorted(classes)!r}"
    )


def _pg_connect(host, port, dbname):
    import psycopg
    conn = psycopg.connect(
        host=host, port=int(port), user=_USER, password=_PASS, dbname=dbname, connect_timeout=30,
        cursor_factory=psycopg.ClientCursor,
    )
    conn.autocommit = True
    return conn


def _pg_connect_with_retry(ctx, host, port, dbname, *, budget_s=600):
    left = ctx.time_left()
    if left is not None:
        budget_s = max(1.0, min(budget_s, left - 10.0))
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return _pg_connect(host, port, dbname)
        except ImportError:
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint/SG warm-up, retried under a deadline
            last = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"{_DATAPLANE_MARKER}: could not open a postgres session at {host}:{port} "
                    f"within {budget_s:.0f}s: {last!r}"
                ) from last
            time.sleep(2)


def _sql_rows(conn, statement):
    cur = conn.cursor()
    try:
        cur.execute(statement)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]
    finally:
        cur.close()


def _emit_marker(conn, marker):
    """Execute a statement whose SQL text carries a per-run uuid, which log_statement=all logs."""
    rows = _sql_rows(conn, f"SELECT '{marker}' AS sim2real_marker")
    assert rows == [(marker,)], (
        f"the marker statement must execute on the engine before its log line can be expected: "
        f"expected [({marker!r},)], engine returned {rows!r}"
    )


def _marker_events(logs, group, marker):
    """Every delivered event in the group whose message contains the marker, across all streams."""
    found = []
    try:
        paginator = logs.get_paginator("filter_log_events")
        for page in paginator.paginate(logGroupName=group, filterPattern=f'"{marker}"'):
            found.extend(page.get("events", []))
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
            return None
        raise
    return found


def _group_exists(logs, group):
    described = logs.describe_log_groups(logGroupNamePrefix=group).get("logGroups", [])
    return any(g.get("logGroupName") == group for g in described)


def _last_event_ms(logs, group):
    """The newest lastEventTimestamp across every stream in the group.

    Not storedBytes: that field updates on a coarse schedule and could not reveal a delivery here.
    """
    newest = None
    for page in logs.get_paginator("describe_log_streams").paginate(logGroupName=group):
        for stream in page.get("logStreams", []):
            stamp = stream.get("lastEventTimestamp")
            if stamp is not None and (newest is None or stamp > newest):
                newest = stamp
    return newest


def _exported_types(rds, inst_id):
    inst = _instance(rds, inst_id)
    assert inst is not None, f"db instance {inst_id} vanished while reading its log-export config"
    return sorted(inst.get("EnabledCloudwatchLogsExports") or [])


def _modify_cw_logs_export(ctx, rds, inst_id, config, *, budget_s=300, what=""):
    """ModifyDBInstance(CloudwatchLogsExportConfiguration=...), retried while RDS answers
    InvalidParameterCombination "previous configuration is in progress", which it does for a while
    after the instance reports 'available'."""
    left = ctx.time_left()
    if left is not None:
        budget_s = max(1.0, min(budget_s, left - 10.0))
    deadline = time.monotonic() + budget_s
    while True:
        try:
            rds.modify_db_instance(
                DBInstanceIdentifier=inst_id,
                CloudwatchLogsExportConfiguration=config,
                ApplyImmediately=True,
            )
            return
        except ClientError as exc:
            err = exc.response.get("Error", {})
            transient = err.get("Code") == "InvalidParameterCombination" and (
                "previous configuration is in progress" in err.get("Message", "")
            )
            if not transient or time.monotonic() >= deadline:
                raise
            time.sleep(2)
# ===== end helpers =====


@tags("axis:negative-delivery", "cap:c3", "cap:c4", "concern:data-plane",
      "concern:negative-classes", "concern:metrics", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A postgres statement reaches /aws/rds/instance/<id>/postgresql while the export is on, stays
    absent for 3x the measured latency after DisableLogTypes, and is delivered again once re-enabled.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_LogAccess.Procedural.UploadtoCloudWatch.html"""
    rds = ctx.client("rds")
    logs = ctx.client("logs")
    account_id = ctx.client("sts").get_caller_identity()["Account"]
    assert account_id.isdigit(), f"caller account id is not numeric: {account_id!r}"

    engine = "postgres"
    ver = _default_engine_version(rds, engine)
    version, family = ver["EngineVersion"], ver["DBParameterGroupFamily"]
    klass = _orderable_class(rds, engine, version)
    subnet_group, sg_id = _network(ctx, 5432)

    pg_name = ctx.unique_name("sim2real-behav-pg-")
    rds.create_db_parameter_group(
        DBParameterGroupName=pg_name,
        DBParameterGroupFamily=family,
        Description="sim2real log_statement=all for CloudWatch Logs export",
        Tags=_TAGS,
    )
    ctx.on_cleanup(
        lambda: _retry_delete(
            lambda: rds.delete_db_parameter_group(DBParameterGroupName=pg_name),
            "DBParameterGroupNotFound",
            what=f"db parameter group {pg_name}",
        )
    )
    rds.modify_db_parameter_group(
        DBParameterGroupName=pg_name,
        Parameters=[
            {
                "ParameterName": "log_statement",
                "ParameterValue": "all",
                "ApplyMethod": "immediate",
            }
        ],
    )
    stored = [
        p
        for page in rds.get_paginator("describe_db_parameters").paginate(
            DBParameterGroupName=pg_name, Source="user"
        )
        for p in page.get("Parameters", [])
        if p.get("ParameterName") == "log_statement"
    ]
    assert [p.get("ParameterValue") for p in stored] == ["all"], (
        f"the parameter group must hold log_statement=all before the instance boots with it; "
        f"DescribeDBParameters reported {stored!r}"
    )

    inst_id = ctx.unique_name("sim2real-behav-inst-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id,
        Engine=engine,
        EngineVersion=version,
        DBInstanceClass=klass,
        AllocatedStorage=20,
        MasterUsername=_USER,
        MasterUserPassword=_PASS,
        DBName=_DB,
        DBParameterGroupName=pg_name,
        DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id],
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        DeletionProtection=False,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))

    inst = _wait_available(ctx, rds, inst_id)
    endpoint = inst.get("Endpoint") or {}
    address, port = endpoint.get("Address"), endpoint.get("Port")
    assert address and port, (
        f"{_DATAPLANE_MARKER}: instance {inst_id} is 'available' but reports no endpoint "
        f"address/port: {endpoint!r}"
    )
    address_dial, port_dial = ctx.endpoint_host(address, int(port))

    # RDS creates this group itself on the first export.
    group = f"/aws/rds/instance/{inst_id}/{_LOG_TYPE}"
    ctx.on_cleanup(
        lambda: _retry_delete(
            lambda: logs.delete_log_group(logGroupName=group),
            "ResourceNotFoundException",
            what=f"log group {group}",
        )
    )

    conn = _pg_connect_with_retry(ctx, address_dial, port_dial, _DB)
    try:
        shown = _sql_rows(conn, "SHOW log_statement")
        assert shown == [("all",)], (
            f"the ENGINE must be running with log_statement=all, not just the API storing it: "
            f"`SHOW log_statement` returned {shown!r}"
        )

        _modify_cw_logs_export(
            ctx, rds, inst_id, {"EnableLogTypes": [_LOG_TYPE]}, what=f"{inst_id} enable {_LOG_TYPE}"
        )
        enabled = _poll_until(
            lambda: _exported_types(rds, inst_id),
            lambda types: _LOG_TYPE in types,
            timeout_s=900,
            interval_s=2,
            ctx=ctx,
            description=f"EnabledCloudwatchLogsExports on {inst_id} listing {_LOG_TYPE!r}",
        )
        assert enabled == [_LOG_TYPE], (
            f"expected exactly [{_LOG_TYPE!r}] exported after EnableLogTypes; instance reports "
            f"{enabled!r}"
        )

        marker_a = f"sim2real-cwlogs-a-{uuid.uuid4().hex}"
        _emit_marker(conn, marker_a)
        started = time.monotonic()
        delivered_a = _poll_until(
            lambda: _marker_events(logs, group, marker_a),
            lambda events: bool(events),
            timeout_s=_DELIVERY_BUDGET_S,
            interval_s=2,
            ctx=ctx,
            description=(
                f"the statement carrying {marker_a!r} arriving in the CloudWatch Logs group "
                f"{group!r} that RDS must create for an exported postgresql log"
            ),
        )
        latency_s = time.monotonic() - started
        assert _group_exists(logs, group), (
            f"RDS must create the log group it exports to: {group!r} is not returned by "
            f"DescribeLogGroups even though an event was read from it"
        )
        assert all(marker_a in e.get("message", "") for e in delivered_a), (
            f"every event matched for {marker_a!r} must actually contain it; got "
            f"{[e.get('message') for e in delivered_a][:2]!r}"
        )

        # A marker that was never executed must not be in the group.
        never = f"sim2real-cwlogs-never-{uuid.uuid4().hex}"
        stray = _marker_events(logs, group, never)
        assert stray == [], (
            f"a marker that was never executed must not appear in {group!r}: querying {never!r} "
            f"returned {len(stray or [])} event(s) {(stray or [])[:1]!r}"
        )

        _modify_cw_logs_export(
            ctx,
            rds,
            inst_id,
            {"DisableLogTypes": [_LOG_TYPE]},
            what=f"{inst_id} disable {_LOG_TYPE}",
        )
        _poll_until(
            lambda: _exported_types(rds, inst_id),
            lambda types: _LOG_TYPE not in types,
            timeout_s=900,
            interval_s=2,
            ctx=ctx,
            description=f"EnabledCloudwatchLogsExports on {inst_id} dropping {_LOG_TYPE!r}",
        )

        marker_b = f"sim2real-cwlogs-b-{uuid.uuid4().hex}"
        _emit_marker(conn, marker_b)
        last_at_disable = _last_event_ms(logs, group)
        assert last_at_disable is not None, (
            f"the second observable is unusable: no stream in {group!r} reports a "
            f"lastEventTimestamp even though marker {marker_a!r} was read from it"
        )
        # Absence is bounded by this calibrated window, not asserted after a re-enable: a
        # statement logged while disabled can be delivered later as backlog once export resumes
        # (EnabledCloudwatchLogsExports reporting the type disabled does not guarantee content
        # logged after that point is never delivered).
        window_s = min(max(3.0 * latency_s, _ABSENCE_FLOOR_S), _ABSENCE_CEILING_S)
        deadline = time.monotonic() + window_s
        while True:
            leaked = _marker_events(logs, group, marker_b)
            assert leaked == [], (
                f"a disabled log export delivered anyway (or the group vanished): expected no "
                f"event for {marker_b!r} in {group!r}, saw {leaked!r} after "
                f"{time.monotonic() - (deadline - window_s):.0f}s of a {window_s:.0f}s window — "
                f"the enabled export had needed only {latency_s:.0f}s"
            )
            now = time.monotonic()
            if now >= deadline:
                break
            time.sleep(min(2.0, deadline - now))
        last_after = _last_event_ms(logs, group)
        assert last_after == last_at_disable, (
            f"no stream in {group!r} may take a newer event while the export is disabled: newest "
            f"lastEventTimestamp was {last_at_disable} at the disable and {last_after} after "
            f"{window_s:.0f}s"
        )

        # Re-enabling proves the pipeline itself recovers, not that marker B stays withheld —
        # the re-enable can deliver it as backlog, which is real AWS behaviour, not a defect.
        _modify_cw_logs_export(
            ctx,
            rds,
            inst_id,
            {"EnableLogTypes": [_LOG_TYPE]},
            what=f"{inst_id} re-enable {_LOG_TYPE}",
        )
        _poll_until(
            lambda: _exported_types(rds, inst_id),
            lambda types: _LOG_TYPE in types,
            timeout_s=900,
            interval_s=2,
            ctx=ctx,
            description=f"EnabledCloudwatchLogsExports on {inst_id} listing {_LOG_TYPE!r} again",
        )
        marker_c = f"sim2real-cwlogs-c-{uuid.uuid4().hex}"
        _emit_marker(conn, marker_c)
        delivered_c = _poll_until(
            lambda: _marker_events(logs, group, marker_c),
            lambda events: bool(events),
            timeout_s=_DELIVERY_BUDGET_S,
            interval_s=2,
            ctx=ctx,
            description=(
                f"the statement carrying {marker_c!r} arriving in {group!r} after the export was "
                f"re-enabled"
            ),
        )
        assert all(marker_c in e.get("message", "") for e in delivered_c), (
            f"every event matched for {marker_c!r} must contain it; got "
            f"{[e.get('message') for e in delivered_c][:2]!r}"
        )
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001 — best-effort session teardown
            pass


# AWS-managed ENIs of resources in the VPC are released asynchronously after their delete returns,
# so network deletes wait (bounded) for them and retry DependencyViolation within one shared window.
_NET_TEARDOWN_S = 1260.0
_NET_ENI_FILTER = {"VpcId": "vpc-id", "SubnetId": "subnet-id", "GroupId": "group-id"}
_NET_DEADLINES: dict = {}


def _delete_net(client, op, **ident):
    import time as _time

    from botocore.exceptions import ClientError as _ClientError

    held = _NET_DEADLINES.get(id(client))
    if held is None or held[0] is not client:
        held = _NET_DEADLINES[id(client)] = (client, _time.monotonic() + _NET_TEARDOWN_S)
    deadline = held[1]
    flt = [{"Name": _NET_ENI_FILTER[k], "Values": [v]} for k, v in ident.items() if k in _NET_ENI_FILTER]
    while _net_enis(client, flt) and _time.monotonic() < deadline:
        _time.sleep(2)
    while True:
        try:
            return getattr(client, op)(**ident)
        except _ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code != "DependencyViolation":
                raise
            if _time.monotonic() >= deadline:
                # Same exception type and code, so a caller catching ClientError still collects it.
                raise type(exc)(
                    {**exc.response, "Error": {**exc.response.get("Error", {}), "Message": (
                        f"{op}({ident}): DependencyViolation after {_NET_TEARDOWN_S}s; "
                        f"ENIs still attached: {_net_enis(client, flt)}"
                    )}},
                    exc.operation_name,
                ) from exc
        _time.sleep(2)


def _net_enis(client, flt):
    from botocore.exceptions import ClientError as _ClientError

    if not flt:
        return []
    try:
        enis = client.describe_network_interfaces(Filters=flt)["NetworkInterfaces"]
    except _ClientError:
        return []  # a diagnostic only: the delete itself still reports its own failure
    return [f"{e['NetworkInterfaceId']}:{e.get('InterfaceType') or e.get('Description', '')[:40]}" for e in enis]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
