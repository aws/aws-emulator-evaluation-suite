"""get-resource-metrics-filter-key-over-256-chars-rejected."""
from __future__ import annotations

import re
import secrets
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resource-metrics-filter-key-over-256-chars-rejected"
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


_FILTER_REFUSED = (
    "ValidationException",
    "Validation error(s) detected: Value at 'metricQueries.1.member.filter' failed to satisfy "
    "constraints.",
    400,
)
_UNKNOWN_DIMENSION = ("InvalidArgumentException", "The specified dimension is not a known dimension", 400)
_GROUP = {"Group": "db.wait_event"}


@tags(
    "axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
    "dp:api", "plane:data",
)
def run(ctx) -> None:
    """A known Filter key is accepted (not graded on narrowing: an idle instance need not return
    per-dimension series); a 256-character one is refused as an unknown dimension; one of 257
    characters, or an empty one, fails constraint validation on the filter.

    Reference: https://docs.aws.amazon.com/performance-insights/latest/APIReference/API_MetricQuery.html
    """
    rds = ctx.client("rds")
    pi = ctx.client("pi")
    dbi, drop = _own_dbi(ctx, rds, "pifilter")

    def _filtered(key: str):
        query = {"Metric": "db.load.avg", "GroupBy": _GROUP, "Filter": {key: "CPU"}}
        return _metrics(pi, dbi, [query])

    answer = _filtered("db.wait_event.type")
    keys = [series["Key"] for series in answer["MetricList"]]
    assert {"Metric": "db.load.avg"} in keys, f"expected the db.load.avg total, got {keys!r}"
    for key in keys:
        if "Dimensions" in key:
            assert key["Dimensions"].get("db.wait_event.type") == "CPU", (
                f"a series outside the db.wait_event.type=CPU filter came back: {key!r}"
            )

    at_bound = "db." + "w" * 253
    assert len(at_bound) == 256, f"expected a 256-character key, built {len(at_bound)}"
    got = _refusal(lambda: _filtered(at_bound))
    assert got == _UNKNOWN_DIMENSION, f"expected a 256-character key refused as unknown, got {got!r}"

    got = _refusal(lambda: _filtered(at_bound + "w"))
    assert got == _FILTER_REFUSED, f"expected a 257-character key refused by validation, got {got!r}"

    got = _refusal(lambda: _filtered(""))
    assert got == _FILTER_REFUSED, f"expected an empty filter key refused by validation, got {got!r}"

    drop()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
