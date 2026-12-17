"""get-resource-metrics-unknown-group-by-group-rejected."""
from __future__ import annotations

import re
import secrets
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "get-resource-metrics-unknown-group-by-group-rejected"
GROUP = "negative-classes"
SERVICES = ["pi"]

_PROVISION_BUDGET_S = 1500.0
_PORT = 5432
_INSTANCE_CLASS = "db.t3.medium"
_SLEEP_S = 20
_DBI_SHAPE = re.compile(r"^db-[A-Z0-9]+$")
_SG_SHAPE = re.compile(r"^sg-[0-9a-f]+$")
_UNKNOWN_GROUP = ("InvalidArgumentException", "The specified group is not a known group")
_WAIT_DIMENSIONS = {"db.wait_event.name", "db.wait_event.type"}
_SLEEP_EVENT = {"db.wait_event.name": "Timeout:PgSleep", "db.wait_event.type": "Timeout"}


def _refusal(fn) -> tuple[str, str, int]:
    """The (code, message, HTTP status) ``fn`` is refused with; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected a refusal, but the call succeeded with {answer!r}")


def _describe(rds, name: str):
    """The instance's description, or None once it is gone."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=name)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _await_state(rds, name: str, want: str | None, budget_s: float):
    """Poll with backoff until the instance reads ``want`` (None: not found); raise past the budget."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        inst = _describe(rds, name)
        state = inst["DBInstanceStatus"] if inst else None
        if state == want:
            return inst
        if state in ("failed", "incompatible-parameters", "incompatible-network"):
            raise AssertionError(f"instance reached {state!r} while waiting for {want!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {state!r} after {budget_s:.0f}s, wanted {want!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _left(ctx, floor_s: float, reserve_s: float = 0.0) -> float:
    """Seconds a wait may take: what the runner leaves less ``reserve_s``, never under ``floor_s``."""
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - reserve_s)


def _delete_group(ec2, sg_id: str, budget_s: float) -> None:
    """Delete the security group, waiting out the interfaces the deleted instance still releases."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(2)


def _own_instance(ctx, rds, ec2, password: str) -> dict:
    """A private PostgreSQL instance of this check's own with Performance Insights on."""
    name = ctx.unique_name("pigroup-")
    subnets = f"{name}-subnets"
    label = [{"Key": "purpose", "Value": "wait-event-grouping"}]
    net = ctx.network()
    zones = {
        az["Name"]
        for opt in rds.describe_orderable_db_instance_options(
            Engine="postgres", DBInstanceClass=_INSTANCE_CLASS
        )["OrderableDBInstanceOptions"]
        for az in opt["AvailabilityZones"]
    }
    subnet_ids = [sid for az, sid in net.private_subnets.items() if az in zones]
    assert len(subnet_ids) >= 2, (
        f"{_INSTANCE_CLASS} is orderable in {sorted(zones)!r}; the private tier spans "
        f"{sorted(net.private_subnets)!r}, and a DB subnet group needs two zones"
    )

    sg_id = ec2.create_security_group(
        GroupName=f"{name}-sg",
        Description="wait event grouping database access",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": label}],
    )["GroupId"]
    made = {"instance": False, "subnets": False}

    def _remove() -> None:
        if made["instance"]:
            try:
                rds.delete_db_instance(
                    DBInstanceIdentifier=name, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
                )
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "DBInstanceNotFound":
                    raise
            _await_state(rds, name, None, _left(ctx, 60.0, reserve_s=60.0))
        if made["subnets"]:
            try:
                rds.delete_db_subnet_group(DBSubnetGroupName=subnets)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "DBSubnetGroupNotFoundFault":
                    raise
        _delete_group(ec2, sg_id, _left(ctx, 60.0, reserve_s=5.0))

    ctx.on_cleanup(_remove)
    assert _SG_SHAPE.match(sg_id), f"expected a security group id shaped sg-<hex>, got {sg_id!r}"
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(_PORT)])
    made["subnets"] = True
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnets,
        DBSubnetGroupDescription="wait event grouping",
        SubnetIds=subnet_ids,
        Tags=label,
    )
    made["instance"] = True
    rds.create_db_instance(
        DBInstanceIdentifier=name,
        DBInstanceClass=_INSTANCE_CLASS,
        Engine="postgres",
        MasterUsername="db_user",
        MasterUserPassword=password,
        AllocatedStorage=20,
        StorageType="gp3",
        BackupRetentionPeriod=0,
        MultiAZ=False,
        PubliclyAccessible=False,
        EnablePerformanceInsights=True,
        PerformanceInsightsRetentionPeriod=7,
        DBSubnetGroupName=subnets,
        VpcSecurityGroupIds=[sg_id],
        Port=_PORT,
        Tags=label,
    )
    inst = _await_state(
        rds, name, "available", min(_PROVISION_BUDGET_S, _left(ctx, 300.0, reserve_s=300.0))
    )
    assert inst.get("PerformanceInsightsEnabled") is True, (
        f"expected Performance Insights on, got {inst.get('PerformanceInsightsEnabled')!r}"
    )
    assert _DBI_SHAPE.match(inst["DbiResourceId"]), (
        f"expected a DbiResourceId shaped db-<id>, got {inst['DbiResourceId']!r}"
    )
    return inst


def _session(psycopg, ctx, inst: dict, password: str):
    """An autocommit session on the instance; a just-available endpoint may refuse briefly."""
    host, port = ctx.endpoint_host(inst["Endpoint"]["Address"], int(inst["Endpoint"]["Port"]))
    deadline = time.monotonic() + min(300.0, _left(ctx, 60.0, reserve_s=600.0))
    while True:
        try:
            conn = psycopg.connect(
                host=host, port=port, user="db_user", password=password,
                dbname="postgres", connect_timeout=20,
            )
            conn.autocommit = True
            return conn
        except psycopg.OperationalError:
            if time.monotonic() > deadline:
                raise
        time.sleep(2)


@tags(
    "axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
    "dp:api", "dp:native", "net:private", "plane:data",
)
def run(ctx) -> None:
    """A session held in pg_sleep shows under GroupBy db.wait_event as a Timeout:PgSleep series of
    db.load.avg beside the total; an unknown, DocumentDB-only or unprefixed group is refused.
    """
    try:
        import psycopg
    except ImportError as exc:
        raise RequiredToolMissing(["psycopg"], "module") from exc

    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    pi = ctx.client("pi")
    password = secrets.token_hex(16)
    inst = _own_instance(ctx, rds, ec2, password)
    dbi = inst["DbiResourceId"]
    conn = _session(psycopg, ctx, inst, password)
    ctx.on_cleanup(conn.close)

    def _metrics(group: str):
        now = datetime.now(timezone.utc)
        return pi.get_resource_metrics(
            ServiceType="RDS",
            Identifier=dbi,
            MetricQueries=[{"Metric": "db.load.avg", "GroupBy": {"Group": group, "Limit": 5}}],
            StartTime=now - timedelta(minutes=20),
            EndTime=now,
            PeriodInSeconds=60,
        )

    def _timeouts(answer) -> list:
        return [
            m for m in answer["MetricList"]
            if m["Key"].get("Dimensions", {}).get("db.wait_event.type") == "Timeout"
            and any(p.get("Value", 0.0) > 0.0 for p in m["DataPoints"])
        ]

    # Hold one session in pg_sleep until the sampled load reaches the API.
    deadline = time.monotonic() + min(900.0, _left(ctx, 120.0, reserve_s=600.0))
    while True:
        with conn.cursor() as cur:
            cur.execute(f"SELECT pg_sleep({_SLEEP_S})")
        answer = _metrics("db.wait_event")
        if _timeouts(answer):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"no Timeout wait-event load appeared; last answer {answer!r}")

    assert answer["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"expected 200, got {answer['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    assert answer["Identifier"] == dbi, "the answer named another resource than the one queried"
    periods = round((answer["AlignedEndTime"] - answer["AlignedStartTime"]).total_seconds() / 60)
    totals = [m for m in answer["MetricList"] if "Dimensions" not in m["Key"]]
    assert len(totals) == 1, f"expected exactly one ungrouped total series, got {len(totals)}"
    assert totals[0]["Key"] == {"Metric": "db.load.avg"}, (
        f"expected the total keyed by the metric alone, got {totals[0]['Key']!r}"
    )

    grouped = [m for m in answer["MetricList"] if "Dimensions" in m["Key"]]
    assert 1 <= len(grouped) <= 5, f"GroupBy Limit 5 answered {len(grouped)} wait-event series"
    sleeping = [m["Key"]["Dimensions"] for m in _timeouts(answer)]
    assert sleeping == [_SLEEP_EVENT], (
        f"expected the held session's load as {_SLEEP_EVENT}, got {sleeping!r}"
    )
    for series in totals + grouped:
        assert series["Key"]["Metric"] == "db.load.avg", (
            f"expected a series of db.load.avg, got {series['Key']!r}"
        )
        assert len(series["DataPoints"]) == periods, (
            f"expected one datapoint per 60 s period of the aligned window ({periods}), "
            f"got {len(series['DataPoints'])} for {series['Key']!r}"
        )
        for point in series["DataPoints"]:
            if "Value" in point:
                assert isinstance(point["Value"], float) and point["Value"] >= 0.0, (
                    f"expected a non-negative float load, got {point['Value']!r}"
                )
    for series in grouped:
        assert set(series["Key"]["Dimensions"]) == _WAIT_DIMENSIONS, (
            f"expected each wait-event series keyed by {sorted(_WAIT_DIMENSIONS)}, "
            f"got {sorted(series['Key']['Dimensions'])}"
        )

    # The documented neighbour group passes the same validation and names the sleep's type.
    by_type = _metrics("db.wait_event_type")
    type_keys = [m["Key"] for m in by_type["MetricList"]]
    assert type_keys.count({"Metric": "db.load.avg"}) == 1, (
        f"expected db.wait_event_type to answer one ungrouped total, got {type_keys!r}"
    )
    assert {
        "Metric": "db.load.avg", "Dimensions": {"db.wait_event_type.name": "Timeout"}
    } in type_keys, f"expected a db.wait_event_type series keyed Timeout, got {type_keys!r}"

    for group in ("db.nonexistent_group", "db.query", "wait_event"):
        got = _refusal(lambda g=group: _metrics(g))
        assert got == (*_UNKNOWN_GROUP, 400), f"expected GroupBy {group} refused as unknown, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
