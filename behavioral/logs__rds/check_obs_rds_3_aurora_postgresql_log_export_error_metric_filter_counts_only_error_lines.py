"""obs-rds-3-aurora-postgresql-log-export-error-metric-filter-counts-only-error-lines."""

from __future__ import annotations

import datetime
import secrets
import string
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "obs-rds-3-aurora-postgresql-log-export-error-metric-filter-counts-only-error-lines"
GROUP = "metrics"
SERVICES = ["logs", "rds"]

_DB = "simparitydb"
_USER = "sim2real"
_ENGINE = "aurora-postgresql"
_LOG_TYPE = "postgresql"
_PATTERN = "ERROR"
#: SQLSTATE undefined_table — what the forced failing statement must raise on the engine.
_UNDEFINED_TABLE = "42P01"
_AVAILABLE_WAIT_S = 1500
_CONNECT_BUDGET_S = 600
_DELIVERY_WAIT_S = 900
_METRIC_WAIT_S = 900
#: Timestamp look-back for the ingestion-time window (event stamps can precede ingestion).
_LOOKBACK_MS = 120_000
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-xsvc"},
    {"Key": "sim2real", "Value": "obs-rds-3-logs-metric"},
]
_DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"


def _poll_until(probe, pred, *, timeout_s, interval_s, description, ctx=None):
    """Poll probe() until pred(value); RAISE on the deadline, never return the last value."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if pred(last):
            return last
        if time.monotonic() >= deadline:
            if ctx is not None and _budget_spent(ctx):
                raise TimeoutError(f"{description}: the run budget ended first; not graded")
            raise AssertionError(
                f"{description} was not observed within {timeout_s:.0f}s; last saw {last!r}"
            )
        time.sleep(interval_s)


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the check's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the check's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


# Codes a delete returns while a dependency is still being released or the resource is mid-change.
_IN_USE_CODES = (
    "DependencyViolation",
    "InvalidDBClusterStateFault",
    "InvalidDBInstanceState",
    "InvalidDBSubnetGroupStateFault",
    "OperationAbortedException",
)


def _retry_delete(fn, *tolerated_codes, timeout_s=900, interval_s=3, what=""):
    """Delete something, returning on its not-found codes and retrying only while a dependency
    still holds it; any other error, or the deadline, raises."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in tolerated_codes:
                return
            if code not in _IN_USE_CODES:
                raise
            last = code
        if time.monotonic() >= deadline:
            raise RuntimeError(f"{what or fn!r} not deleted, last error {last!r}")
        time.sleep(interval_s)


def _password():
    """A fresh random admin password per run; letters and digits."""
    alphabet = string.ascii_letters + string.digits
    return "S2r" + "".join(secrets.choice(alphabet) for _ in range(29))


def _network(ctx, port):
    """A security group admitting only the in-VPC runner and a DB subnet group over the shared
    network's private subnets in two AZs."""
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    net = ctx.network()
    azs = sorted(net.private_subnets)
    assert len(azs) >= 2, (
        f"a DB subnet group needs subnets in at least 2 availability zones; the shared network "
        f"has private subnets in {azs!r}")
    subnet_ids = [net.private_subnets[az] for az in azs[:2]]

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-sg-"),
        Description="sim2real Aurora postgres log-export metric check",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: _delete_net(ec2, "delete_security_group", GroupId=sg_id), "InvalidGroup.NotFound",
        what=f"security group {sg_id}"))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])

    group_name = ctx.unique_name("sim2real-xsvc-subnets-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group_name,
        DBSubnetGroupDescription="sim2real Aurora postgres log-export metric check",
        SubnetIds=subnet_ids,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group_name),
        "DBSubnetGroupNotFoundFault", what=f"db subnet group {group_name}"))
    return group_name, sg_id


def _instance(rds, inst_id):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _cluster(rds, cl_id):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=cl_id)["DBClusters"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBClusterNotFoundFault":
            return None
        raise


def _delete_instance(rds, inst_id):
    _retry_delete(
        lambda: rds.delete_db_instance(DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True),
        "DBInstanceNotFound", timeout_s=1500, what=f"db instance {inst_id}")
    try:
        _poll_until(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1800,
                    interval_s=3, description=f"db instance {inst_id} disappearing")
    except AssertionError as exc:
        raise RuntimeError(f"{exc}") from exc


def _delete_cluster(rds, cl_id):
    _retry_delete(
        lambda: rds.delete_db_cluster(DBClusterIdentifier=cl_id, SkipFinalSnapshot=True),
        "DBClusterNotFoundFault", timeout_s=1500, what=f"db cluster {cl_id}")
    try:
        _poll_until(lambda: _cluster(rds, cl_id), lambda c: c is None, timeout_s=1800,
                    interval_s=3, description=f"db cluster {cl_id} disappearing")
    except AssertionError as exc:
        raise RuntimeError(f"{exc}") from exc


def _delete_log_group(logs, group):
    """Delete the group RDS created, then re-delete for a bounded window: a buffered export can
    flush after the cluster is gone and recreate it."""
    for _ in range(4):
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                raise RuntimeError(f"log group {group}: {exc}") from exc
        time.sleep(15)
        described = logs.describe_log_groups(logGroupNamePrefix=group).get("logGroups", [])
        if not any(g.get("logGroupName") == group for g in described):
            return
    raise RuntimeError(f"log group {group} kept reappearing after delete")


def _default_engine_version(rds):
    versions = rds.describe_db_engine_versions(Engine=_ENGINE, DefaultOnly=True).get(
        "DBEngineVersions", [])
    assert versions, f"no default {_ENGINE!r} engine version is orderable in {rds.meta.region_name}"
    return versions[0]["EngineVersion"]


def _orderable_class(rds, version):
    classes = set()
    for page in rds.get_paginator("describe_orderable_db_instance_options").paginate(
            Engine=_ENGINE, EngineVersion=version):
        for opt in page.get("OrderableDBInstanceOptions", []):
            classes.add(opt["DBInstanceClass"])
    for want in ("db.serverless", "db.t4g.medium", "db.t3.medium"):
        if want in classes:
            return want
    raise AssertionError(
        f"no small orderable instance class for {_ENGINE} {version}; offered {sorted(classes)!r}")


def _pg_connect_with_retry(host, port, password, *, budget_s, ctx=None):
    import psycopg
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            conn = psycopg.connect(host=host, port=int(port), user=_USER, password=password,
                                    dbname=_DB, connect_timeout=30,
                                    cursor_factory=psycopg.ClientCursor)
            conn.autocommit = True
            return conn
        except Exception as exc:  # noqa: BLE001 — endpoint DNS / SG warm-up, retried under a deadline
            last = exc
            if time.monotonic() >= deadline:
                if ctx is not None and _budget_spent(ctx):
                    raise TimeoutError(
                        f"a postgres session at {host}:{port}: the run budget ended first; not graded"
                    ) from last
                raise AssertionError(
                    f"{_DATAPLANE_MARKER}: could not open a postgres session at {host}:{port} "
                    f"within {budget_s:.0f}s: {last!r}") from last
            time.sleep(2)


def _raise_log(conn, marker):
    """Write a server-log line carrying `marker` at level LOG (emitted under the default
    log_min_messages=warning), with no ERROR anywhere in it."""
    cur = conn.cursor()
    try:
        cur.execute(f"DO $$ BEGIN RAISE LOG '{marker}'; END $$")
    finally:
        cur.close()


def _events(logs, group, pattern, *, start_ms=None):
    """Every delivered event in the group matching the CloudWatch Logs filter pattern (every event
    when pattern is None); None if the group does not exist yet."""
    kw = {"logGroupName": group}
    if pattern is not None:
        kw["filterPattern"] = pattern
    if start_ms is not None:
        kw["startTime"] = start_ms
    found = []
    try:
        for page in logs.get_paginator("filter_log_events").paginate(**kw):
            found.extend(page.get("events", []))
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
            return None
        raise
    return found


def _metric_sum(cw, namespace, name, since):
    now = datetime.datetime.now(datetime.timezone.utc)
    points = cw.get_metric_statistics(
        Namespace=namespace, MetricName=name,
        StartTime=since - datetime.timedelta(minutes=5),
        EndTime=now + datetime.timedelta(minutes=5),
        Period=60, Statistics=["Sum"],
    ).get("Datapoints", [])
    return sum(p.get("Sum", 0.0) for p in points)


@tags(
    "axis:negative-delivery",
    "concern:data-plane",
    "concern:metrics",
    "concern:negative-classes",
    "dp:native",
    "net:private",
    "plane:data",
    "cap:c1",
    "cap:c5",
)
def run(ctx) -> None:
    """Aurora PostgreSQL exports its postgresql log to the group RDS creates, and an ERROR metric filter
    there counts exactly the ERROR lines (a 42P01 failure) and not the non-ERROR lines beside them.
    """
    try:
        rds = ctx.client("rds")
        logs = ctx.client("logs")
        cw = ctx.client("cloudwatch")
        account_id = ctx.client("sts").get_caller_identity()["Account"]
        assert account_id.isdigit(), f"caller account id is not numeric: {account_id!r}"

        version = _default_engine_version(rds)
        klass = _orderable_class(rds, version)
        subnet_group, sg_id = _network(ctx, 5432)
        password = _password()

        cl_id = ctx.unique_name("sim2real-xsvc-aurlog-")
        group = f"/aws/rds/cluster/{cl_id}/{_LOG_TYPE}"
        # Registered BEFORE the cluster so LIFO deletes the group only after the cluster is gone.
        ctx.on_cleanup(lambda: _delete_log_group(logs, group))

        cluster_kwargs = dict(
            DBClusterIdentifier=cl_id,
            Engine=_ENGINE,
            EngineVersion=version,
            MasterUsername=_USER,
            MasterUserPassword=password,
            DatabaseName=_DB,
            DBSubnetGroupName=subnet_group,
            VpcSecurityGroupIds=[sg_id],
            EnableCloudwatchLogsExports=[_LOG_TYPE],
            BackupRetentionPeriod=1,
            DeletionProtection=False,
            Tags=_TAGS,
        )
        if klass == "db.serverless":
            cluster_kwargs["ServerlessV2ScalingConfiguration"] = {"MinCapacity": 0.5, "MaxCapacity": 2.0}
        # EnableCloudwatchLogsExports (not StartExportTask, which exports snapshot data) exports logs.
        rds.create_db_cluster(**cluster_kwargs)
        ctx.on_cleanup(lambda: _delete_cluster(rds, cl_id))

        writer_id = ctx.unique_name("sim2real-xsvc-aurlog-w-")
        rds.create_db_instance(
            DBInstanceIdentifier=writer_id,
            DBClusterIdentifier=cl_id,
            Engine=_ENGINE,
            DBInstanceClass=klass,
            PubliclyAccessible=False,
            Tags=_TAGS,
        )
        ctx.on_cleanup(lambda: _delete_instance(rds, writer_id))

        _poll_until(
            lambda: _instance(rds, writer_id),
            lambda i: i is not None and i.get("DBInstanceStatus") == "available",
            timeout_s=_budget_s(ctx, _AVAILABLE_WAIT_S), interval_s=2, ctx=ctx,
            description=f"aurora writer {writer_id} reaching 'available'")
        cluster = _poll_until(
            lambda: _cluster(rds, cl_id),
            lambda c: c is not None and c.get("Status") == "available",
            timeout_s=_budget_s(ctx, _AVAILABLE_WAIT_S), interval_s=2, ctx=ctx,
            description=f"aurora cluster {cl_id} reaching 'available'")
        assert sorted(cluster.get("EnabledCloudwatchLogsExports") or []) == [_LOG_TYPE], (
            f"cluster {cl_id} must report EnabledCloudwatchLogsExports == [{_LOG_TYPE!r}]; got "
            f"{cluster.get('EnabledCloudwatchLogsExports')!r}")
        host, port = cluster.get("Endpoint"), cluster.get("Port")
        assert host and port, (
            f"{_DATAPLANE_MARKER}: cluster {cl_id} is 'available' but reports no writer endpoint: "
            f"Endpoint={host!r} Port={port!r}")
        host_dial, port_dial = ctx.endpoint_host(host, int(port))

        conn = _pg_connect_with_retry(host_dial, port_dial, password, budget_s=_budget_s(ctx, _CONNECT_BUDGET_S), ctx=ctx)
        try:
            # --- leg 1: a marker line written over SQL reaches the group RDS must create.
            marker_a = f"sim2real-obs-a-{uuid.uuid4().hex}"
            _raise_log(conn, marker_a)
            delivered_a = _poll_until(
                lambda: _events(logs, group, f'"{marker_a}"'),
                lambda ev: bool(ev),
                timeout_s=_budget_s(ctx, _DELIVERY_WAIT_S), interval_s=2, ctx=ctx,
                description=f"the RAISE LOG line {marker_a!r} arriving in {group!r}")
            described = logs.describe_log_groups(logGroupNamePrefix=group).get("logGroups", [])
            assert [g.get("logGroupName") for g in described] == [group], (
                f"RDS must create exactly the log group {group!r}; DescribeLogGroups with that prefix "
                f"returned {[g.get('logGroupName') for g in described]!r}")
            assert all(marker_a in e.get("message", "") for e in delivered_a), (
                f"every event matched for {marker_a!r} must contain it; got "
                f"{[e.get('message') for e in delivered_a][:2]!r}")
            assert not any(_PATTERN in e.get("message", "") for e in delivered_a), (
                f"the marker line must not itself contain {_PATTERN!r}, or the selectivity leg below "
                f"proves nothing: {[e.get('message') for e in delivered_a][:1]!r}")

            # --- the metric filter on that group.
            namespace = f"Sim2Real/{ctx.unique_name('obs-rds-3-')}"
            metric_name = "AuroraPostgresErrorLines"
            filter_name = ctx.unique_name("sim2real-xsvc-err-")
            filter_created = datetime.datetime.now(datetime.timezone.utc)
            logs.put_metric_filter(
                logGroupName=group, filterName=filter_name, filterPattern=_PATTERN,
                metricTransformations=[{
                    "metricName": metric_name, "metricNamespace": namespace, "metricValue": "1",
                }],
            )
            ctx.on_cleanup(lambda: _retry_delete(
                lambda: logs.delete_metric_filter(logGroupName=group, filterName=filter_name),
                "ResourceNotFoundException", timeout_s=120, interval_s=10,
                what=f"metric filter {filter_name}"))
            stored = logs.describe_metric_filters(
                logGroupName=group, filterNamePrefix=filter_name).get("metricFilters", [])
            assert [(f.get("filterName"), f.get("filterPattern")) for f in stored] == [
                (filter_name, _PATTERN)], (
                f"DescribeMetricFilters must return exactly the filter just put; got {stored!r}")
            # A metric filter evaluates events INGESTED after it exists, so the window is defined on
            # ingestionTime against the filter's own server-side creationTime — never on the event
            # timestamp (an exported postgres line carries the engine's own log-line stamp, which can
            # precede both ingestion and the filter) and never on this host's clock.
            since_ms = stored[0].get("creationTime")
            assert isinstance(since_ms, int) and since_ms > 0, (
                f"DescribeMetricFilters must report the filter's creationTime; got {stored[0]!r}")

            def _window(pattern):
                """Events matching `pattern` (all events when None) ingested at or after since_ms.
                The timestamp query looks back 2 minutes only to catch stamps that precede ingestion."""
                got = _events(logs, group, pattern, start_ms=since_ms - _LOOKBACK_MS) or []
                return [e for e in got if e.get("ingestionTime", 0) >= since_ms]

            # --- barrier: a non-ERROR line written AFTER the filter is delivered.
            marker_b = f"sim2real-obs-b-{uuid.uuid4().hex}"
            _raise_log(conn, marker_b)
            barrier = _poll_until(
                lambda: _events(logs, group, f'"{marker_b}"'),
                lambda ev: bool(ev),
                timeout_s=_budget_s(ctx, _DELIVERY_WAIT_S), interval_s=2, ctx=ctx,
                description=f"the RAISE LOG line {marker_b!r} arriving in {group!r}")
            assert all(e.get("ingestionTime", 0) >= since_ms for e in barrier), (
                f"the barrier line was written after the filter existed, so it must be ingested after "
                f"the filter's creationTime {since_ms}; got "
                f"{[(e.get('timestamp'), e.get('ingestionTime')) for e in barrier]!r}")

            # --- force a failing statement: the engine must reject it, and log an ERROR line.
            import psycopg

            missing_table = f"sim2real_missing_{uuid.uuid4().hex}"
            cur = conn.cursor()
            try:
                cur.execute(f"SELECT * FROM {missing_table}")
                rows = cur.fetchall()
                raise AssertionError(
                    f"SELECT from never-created table {missing_table!r} must fail; returned {rows!r}")
            except psycopg.Error as exc:
                assert exc.sqlstate == _UNDEFINED_TABLE, (
                    f"the failing statement must raise SQLSTATE {_UNDEFINED_TABLE!r} (undefined_table); "
                    f"got {exc.sqlstate!r}: {exc!r}")
            finally:
                cur.close()

            error_lines = _poll_until(
                lambda: [e for e in _window(_PATTERN) if missing_table in e.get("message", "")],
                lambda ev: bool(ev),
                timeout_s=_budget_s(ctx, _DELIVERY_WAIT_S), interval_s=2, ctx=ctx,
                description=f"an {_PATTERN} line naming {missing_table!r} arriving in {group!r}")
            assert all(_PATTERN in e.get("message", "") for e in error_lines), (
                f"events matched by {_PATTERN!r} must contain it; got "
                f"{[e.get('message') for e in error_lines][:2]!r}")

            # --- the metric increments, and counts exactly the matching lines and nothing else.
            def _both():
                return _metric_sum(cw, namespace, metric_name, filter_created), len(_window(_PATTERN))

            total, matching_count = _poll_until(
                _both,
                lambda pair: pair[0] >= 1 and pair[0] == pair[1],
                timeout_s=_budget_s(ctx, _METRIC_WAIT_S), interval_s=2, ctx=ctx,
                description=(
                    f"custom metric {namespace}/{metric_name} Sum reaching >=1 and equalling the count "
                    f"of {_PATTERN!r} events ingested into {group!r} since the filter was created  "
                    f"(sum, count)"))
            all_since = _window(None)
            non_matching = [e for e in all_since if _PATTERN not in e.get("message", "")]
            assert any(marker_b in e.get("message", "") for e in non_matching), (
                f"the barrier line {marker_b!r} must be among the delivered events the filter did NOT "
                f"match; {len(all_since)} events ingested since the filter, {len(non_matching)} "
                f"non-matching, barrier stamps "
                f"{[(e.get('timestamp'), e.get('ingestionTime')) for e in barrier]!r}, since {since_ms}")
            assert total == matching_count < len(all_since), (
                f"the metric must count only {_PATTERN!r} lines: Sum={total!r}, matching events="
                f"{matching_count}, all events ingested since the filter={len(all_since)}")
        finally:
            try:
                conn.close()
            except Exception:  # noqa: BLE001 — best-effort session teardown
                pass

    finally:
        # Teardown runs inside the check's own budget: the post-check cleanup pass is bounded
        # at 60 s, which cannot wait out an RDS delete.
        ctx.run_cleanups()


# Resources in the VPC delete asynchronously and leave ENIs behind, so network deletes wait for
# those ENIs and retry DependencyViolation within one bounded window shared by the check.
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
