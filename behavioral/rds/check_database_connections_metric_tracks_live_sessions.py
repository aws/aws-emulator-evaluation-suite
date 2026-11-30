"""database-connections-metric-tracks-live-sessions."""

from __future__ import annotations

import secrets
import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "database-connections-metric-tracks-live-sessions"
GROUP = "server-side"
SERVICES = ["rds"]

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
#: Extra client sessions opened on top of the probe session. Small enough to stay far below any
#: class default for max_connections (so this check never accidentally becomes a cap test) and
#: large enough that it cannot be confused with RDS's own housekeeping connections.
_SESSIONS = 7
_APP_NAME = "sim2real-dbconn-probe"
#: How long the sessions are held open. Two full 60s CloudWatch periods, so at least one period is
#: fully covered by the open sessions rather than straddling their open/close.
_HOLD_S = 150
#: Ceilings on CloudWatch publication, not sleeps: `_poll_until` RAISES when they are exceeded.
_METRIC_BUDGET_S = 900
_DROP_BUDGET_S = 900
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "database-connections-metric"},
]
#: Emitted on any failure to reach the postgres wire, so "no data plane at all" reads as a FAIL.
_DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"


def _poll_until(probe, pred, *, timeout_s, interval_s, description):
    """Poll probe() until pred(value); RAISE on the deadline, never return the last value."""
    deadline = time.monotonic() + timeout_s
    last = None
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
    """A security group admitting only the in-VPC runner on *port* and a DB subnet group over the
    run's shared network's private subnets; the check never modifies the network.
    """
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")

    net = ctx.network()
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS data-plane connectivity",
        VpcId=net.vpc_id,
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
        SubnetIds=net.private_subnet_ids,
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
    """DescribeDBInstances for one id, or None when it no longer exists."""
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


def _default_engine_version(rds, engine):
    """The engine's current default version. Derived, never pinned: the default moves."""
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get(
        "DBEngineVersions", []
    )
    assert versions, f"no default {engine!r} engine version is orderable in {rds.meta.region_name}"
    return versions[0]


def _orderable_class(rds, engine, version):
    """The smallest orderable instance class for (engine, version) in THIS region, paginated."""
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


def _pg_connect(host, port, dbname, *, application_name):
    """Open a real postgres connection over the wire, labelled so the ENGINE can count it."""
    import psycopg
    conn = psycopg.connect(
        host=host,
        port=int(port),
        user=_USER,
        password=_PASS,
        dbname=dbname,
        connect_timeout=30,
        application_name=application_name,
        cursor_factory=psycopg.ClientCursor,
    )
    conn.autocommit = True
    return conn


def _pg_connect_with_retry(host, port, dbname, *, application_name, budget_s=600):
    """_pg_connect inside a bounded retry: a just-available endpoint refuses briefly. Never a
    skip — a connection that never opens is a scored data-plane FAIL."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return _pg_connect(host, port, dbname, application_name=application_name)
        except ImportError:
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint/SG warm-up, retried under a deadline
            last = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"{_DATAPLANE_MARKER}: could not open a postgres session at {host}:{port} "
                    f"within {budget_s}s: {last!r}"
                ) from last
            time.sleep(10)


def _sql_rows(conn, statement, params=None):
    """Execute one statement; return its rows ([] when it produces no result set)."""
    cur = conn.cursor()
    try:
        cur.execute(statement, params)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]
    finally:
        cur.close()


def _datapoints(cw, inst_id, start, end):
    """AWS/RDS DatabaseConnections Maximum datapoints for ONE instance, sorted by period start."""
    try:
        resp = cw.get_metric_statistics(
            Namespace="AWS/RDS",
            MetricName="DatabaseConnections",
            Dimensions=[{"Name": "DBInstanceIdentifier", "Value": inst_id}],
            StartTime=start,
            EndTime=end,
            Period=60,
            Statistics=["Maximum"],
        )
    except ClientError as exc:
        raise AssertionError(
            f"GetMetricStatistics for {inst_id!r} rejected the window start={start.isoformat()} "
            f"end={end.isoformat()}: {exc}"
        ) from exc
    return sorted(resp.get("Datapoints", []), key=lambda d: d["Timestamp"])


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-metrics.html
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:metrics",
      "dp:native", "net:private", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """AWS/RDS DatabaseConnections (Unit Count) rises to at least the engine's pg_stat_activity count
    of the opened sessions, returns nothing for an unknown instance id, and falls once they close.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-metrics.html"""
    rds = ctx.client("rds")
    cw = ctx.client("cloudwatch")
    account_id = ctx.client("sts").get_caller_identity()["Account"]
    assert account_id.isdigit(), f"caller account id is not numeric: {account_id!r}"

    engine = "postgres"
    version = _default_engine_version(rds, engine)["EngineVersion"]
    klass = _orderable_class(rds, engine, version)
    subnet_group, sg_id = _network(ctx, 5432)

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
        DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id],
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        DeletionProtection=False,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))

    inst = _poll_until(
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=1800,
        interval_s=20,
        description=f"db instance {inst_id} reaching 'available' so sessions can be opened",
    )
    endpoint = inst.get("Endpoint") or {}
    address, port = endpoint.get("Address"), endpoint.get("Port")
    assert address and port, (
        f"{_DATAPLANE_MARKER}: instance {inst_id} is 'available' but reports no endpoint "
        f"address/port: {endpoint!r}"
    )
    address_dial, port_dial = ctx.endpoint_host(address, int(port))

    sessions = []
    try:
        probe = _pg_connect_with_retry(address_dial, port_dial, _DB, application_name=_APP_NAME)
        sessions.append(probe)
        for _ in range(_SESSIONS):
            sessions.append(_pg_connect(address_dial, port_dial, _DB, application_name=_APP_NAME))

        window_start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=1)

        # --- (a) ground truth: the ENGINE's own count of this check's sessions.
        engine_count = _poll_until(
            lambda: _sql_rows(
                probe,
                "SELECT count(*) FROM pg_stat_activity WHERE application_name = %s",
                (_APP_NAME,),
            ),
            lambda rows: rows == [(len(sessions),)],
            timeout_s=120,
            interval_s=5,
            description=(
                f"pg_stat_activity reporting all {len(sessions)} sessions labelled {_APP_NAME!r}"
            ),
        )[0][0]
        assert engine_count == len(sessions), (
            f"the engine must see every session this check opened: expected {len(sessions)} rows "
            f"in pg_stat_activity with application_name={_APP_NAME!r}, engine reported "
            f"{engine_count}"
        )

        # Hold across two whole CloudWatch periods, re-asserting every iteration that the engine
        # still counts exactly N sessions, so a dropped session fails here, not as a lower peak.
        hold_deadline = time.monotonic() + _HOLD_S
        samples = 0
        while time.monotonic() < hold_deadline:
            alive = [_sql_rows(c, "SELECT 1") for c in sessions]
            assert alive == [[(1,)]] * len(sessions), (
                f"expected all {len(sessions)} held sessions to answer SELECT 1 throughout the "
                f"{_HOLD_S}s hold; at sample {samples} got {alive!r}"
            )
            held = _sql_rows(
                probe,
                "SELECT count(*) FROM pg_stat_activity WHERE application_name = %s",
                (_APP_NAME,),
            )
            assert held == [(engine_count,)], (
                f"the engine's own session count must stay at {engine_count} for the whole hold; "
                f"at sample {samples} pg_stat_activity reported {held!r}"
            )
            samples += 1
            time.sleep(15)
        assert samples >= 3, (
            f"the hold window took too few samples to establish the peak: {samples} (expected >= 3 "
            f"across {_HOLD_S}s)"
        )

        # --- (b) a datapoint accounts for at least those sessions; `>=` because RDS keeps its
        # own housekeeping connections.
        peak_point = _poll_until(
            lambda: _datapoints(
                cw, inst_id, window_start, datetime.datetime.now(datetime.timezone.utc)
            ),
            lambda points: any(p["Maximum"] >= engine_count for p in points),
            timeout_s=_METRIC_BUDGET_S,
            interval_s=30,
            description=(
                f"an AWS/RDS DatabaseConnections datapoint for {inst_id} reporting at least the "
                f"{engine_count} sessions the engine itself counted"
            ),
        )
        peak = max(p["Maximum"] for p in peak_point)
        assert peak >= engine_count, (
            f"expected the maximum DatabaseConnections datapoint for {inst_id} to be >= the "
            f"{engine_count} sessions pg_stat_activity reported; highest datapoint was {peak}"
        )
        units = sorted({p.get("Unit") for p in peak_point})
        assert units == ["Count"], (
            f"expected every AWS/RDS DatabaseConnections datapoint to carry Unit 'Count'; got "
            f"{units!r}"
        )

        # --- (c) structural barrier: the series is scoped to THIS instance's dimension.
        absent_id = ctx.unique_name("sim2real-behav-nosuch-")
        assert _instance(rds, absent_id) is None, (
            f"the dimension-scoping control requires an identifier that names no instance, but "
            f"{absent_id!r} exists"
        )
        stray = _datapoints(
            cw, absent_id, window_start, datetime.datetime.now(datetime.timezone.utc)
        )
        assert stray == [], (
            f"AWS/RDS DatabaseConnections must be scoped to its DBInstanceIdentifier dimension: "
            f"querying the nonexistent identifier {absent_id!r} returned {len(stray)} datapoint(s) "
            f"{stray[:2]!r}"
        )
    finally:
        for conn in sessions:
            try:
                conn.close()
            except Exception:  # noqa: BLE001 — best-effort session teardown
                pass

    # --- (d) the fall: a period that begins after the close reports fewer connections.
    closed_at = datetime.datetime.now(datetime.timezone.utc)
    after = closed_at + datetime.timedelta(seconds=90)

    def _post_close_drops():
        # GetMetricStatistics rejects StartTime >= EndTime, so wait until a full 60s Period past
        # `after` has elapsed instead of sending a request whose bounds share one bucket.
        now = datetime.datetime.now(datetime.timezone.utc)
        if now < after + datetime.timedelta(seconds=65):
            return []
        return [p for p in _datapoints(cw, inst_id, after, now) if p["Maximum"] < peak]

    dropped = _poll_until(
        _post_close_drops,
        lambda points: bool(points),
        timeout_s=_DROP_BUDGET_S,
        interval_s=30,
        description=(
            f"an AWS/RDS DatabaseConnections datapoint for {inst_id} published after "
            f"{closed_at.isoformat()} reporting fewer than the peak {peak} connections"
        ),
    )
    lowest = min(p["Maximum"] for p in dropped)
    assert lowest < peak, (
        f"after all {len(sessions)} sessions were closed the metric must fall: expected a "
        f"datapoint after {closed_at.isoformat()} below the peak {peak}, lowest seen was {lowest}"
    )


# Async deletes (load balancers, endpoints, instances) leave AWS-managed ENIs behind briefly, so an
# immediate subnet/SG/VPC delete fails with DependencyViolation. Wait (bounded) for the ENIs to go,
# retry inside the same window, and raise naming any ENIs still attached.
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
        _time.sleep(10)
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
        _time.sleep(10)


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
