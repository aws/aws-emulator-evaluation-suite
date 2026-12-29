"""get-resource-metrics-group-by-dimensions-over-ten-or-off-pattern-rejected."""
from __future__ import annotations

import re
import secrets
import time
from datetime import datetime, timedelta, timezone

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resource-metrics-group-by-dimensions-over-ten-or-off-pattern-rejected"
GROUP = "negative-classes"
SERVICES = ["pi"]

_DBI = re.compile(r"^db-[A-Z0-9]+$")

_WAIT_BUDGET_S = 1500.0
_CLASS = "db.t3.medium"


def _room(ctx, cap_s: float, keep_s: float) -> float:
    """A wait's cap: ``cap_s``, cut to what the runner leaves less ``keep_s``, at least 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - keep_s))


def _instance(rds, name: str):
    """The DB instance's description, or None when it does not exist."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=name)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _wait_for(rds, name: str, goal, budget_s: float):
    """Poll until the instance reads ``goal`` (None: gone); raise on a failed state or timeout."""
    stop = time.monotonic() + budget_s
    pause = 2.0
    while True:
        inst = _instance(rds, name)
        state = None if inst is None else inst["DBInstanceStatus"]
        if state == goal:
            return inst
        if state in ("failed", "incompatible-network", "incompatible-parameters"):
            raise AssertionError(f"instance went {state!r} before reaching {goal!r}")
        if time.monotonic() > stop:
            raise AssertionError(f"instance was {state!r} after {budget_s:.0f}s; expected {goal!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the refusal ``fn`` meets; a success raises, quoting it."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err["Code"], err.get("Message", ""), status
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _own_dbi(ctx, rds, label: str) -> tuple:
    """An own PostgreSQL instance with Performance Insights on: its resource id and its delete."""
    net = ctx.network()
    name = ctx.unique_name(f"sim2real-{label}-").lower()
    subnet_group = f"{name}-subnets"
    zones = {
        az["Name"]
        for opt in rds.describe_orderable_db_instance_options(
            Engine="postgres", DBInstanceClass=_CLASS
        )["OrderableDBInstanceOptions"]
        for az in opt["AvailabilityZones"]
    }
    usable = [sid for az, sid in net.subnets.items() if az in zones][:2]
    assert len(usable) == 2, f"a DB subnet group needs two zones offering {_CLASS}; got {usable!r}"
    marks = [{"Key": "sim2real", "Value": CHECK}]
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group, DBSubnetGroupDescription="sim2real metrics request bounds",
        SubnetIds=usable, Tags=marks,
    )

    def _drop_subnet_group() -> None:
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=subnet_group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBSubnetGroupNotFoundFault":
                raise

    ctx.on_cleanup(_drop_subnet_group)

    def _drop_instance() -> None:
        try:
            rds.delete_db_instance(
                DBInstanceIdentifier=name, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBInstanceNotFound":
                raise
        _wait_for(rds, name, None, _room(ctx, 900.0, 20.0))

    rds.create_db_instance(
        DBInstanceIdentifier=name, DBInstanceClass=_CLASS, Engine="postgres",
        MasterUsername="bounds_admin", MasterUserPassword=secrets.token_hex(16),
        AllocatedStorage=20, StorageType="gp3", BackupRetentionPeriod=0, MultiAZ=False,
        PubliclyAccessible=False, EnablePerformanceInsights=True,
        PerformanceInsightsRetentionPeriod=7, DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[net.security_group_id], Tags=marks,
    )
    # The subnet group stays until the instance is gone.
    ctx.on_cleanup(_drop_instance, holds_earlier=True)
    inst = _wait_for(rds, name, "available", _room(ctx, _WAIT_BUDGET_S, 420.0))
    assert inst.get("PerformanceInsightsEnabled") is True, (
        f"expected Performance Insights on, got {inst.get('PerformanceInsightsEnabled')!r}"
    )
    dbi = inst["DbiResourceId"]
    assert _DBI.match(dbi), f"expected a DbiResourceId shaped db-<id>, got {dbi!r}"
    return dbi, _drop_instance


def _metrics(pi, dbi: str, queries: list, **extra):
    """GetResourceMetrics over the last ten minutes at one-minute periods."""
    now = datetime.now(timezone.utc)
    return pi.get_resource_metrics(
        ServiceType="RDS", Identifier=dbi, MetricQueries=queries,
        StartTime=now - timedelta(minutes=10), EndTime=now, PeriodInSeconds=60, **extra,
    )


_DIMENSIONS_REFUSED = (
    "ValidationException",
    "Validation error(s) detected: Value at 'metricQueries.1.member.groupBy.dimensions' failed to "
    "satisfy constraints.",
    400,
)
_UNKNOWN_DIMENSION = ("InvalidArgumentException", "The specified dimension is not a known dimension", 400)
_PAIR = ["db.wait_event.name", "db.wait_event.type"]


@tags(
    "axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
    "dp:api", "plane:data",
)
def run(ctx) -> None:
    """GroupBy.Dimensions takes one to ten pattern-matching entries: none, eleven, or one with a
    '!' fail validation, while a pattern-legal unknown name is refused as an unknown dimension.

    Reference: https://docs.aws.amazon.com/performance-insights/latest/APIReference/API_DimensionGroup.html
    """
    rds = ctx.client("rds")
    pi = ctx.client("pi")
    dbi, drop = _own_dbi(ctx, rds, "pidims")

    def _grouped(dimensions: list, client=pi):
        query = {
            "Metric": "db.load.avg",
            "GroupBy": {"Group": "db.wait_event", "Dimensions": dimensions},
        }
        return _metrics(client, dbi, [query])

    for dimensions in (["db.wait_event.type"], _PAIR * 5):
        answer = _grouped(dimensions)
        keys = [series["Key"] for series in answer["MetricList"]]
        assert {"Metric": "db.load.avg"} in keys, (
            f"expected the db.load.avg total for {len(dimensions)} dimensions, got {keys!r}"
        )
        for key in keys:
            assert set(key.get("Dimensions", {})) <= set(dimensions), (
                f"a series keyed outside the requested dimensions came back: {key!r}"
            )

    # The SDK refuses an empty list before sending it, so this request skips that check.
    unchecked = ctx.client("pi", config=Config(parameter_validation=False))
    got = _refusal(lambda: _grouped([], unchecked))
    assert got == _DIMENSIONS_REFUSED, f"expected an empty dimension list refused, got {got!r}"

    eleven = (_PAIR * 6)[:11]
    got = _refusal(lambda: _grouped(eleven))
    assert got == _DIMENSIONS_REFUSED, f"expected eleven dimensions refused, got {got!r}"

    got = _refusal(lambda: _grouped(["db.wait_event.type!"]))
    assert got == _DIMENSIONS_REFUSED, f"expected a '!' in a dimension refused by its pattern, got {got!r}"

    # A space is inside the pattern, so the name reaches the dimension lookup instead.
    got = _refusal(lambda: _grouped(["db.wait_event.type "]))
    assert got == _UNKNOWN_DIMENSION, f"expected a trailing-space dimension refused as unknown, got {got!r}"

    drop()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
