"""instance-metric-and-dimension-vocabulary-rejected."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-metric-and-dimension-vocabulary-rejected"
GROUP = "negative-classes"
SERVICES = ["pi"]

_ENGINE = "mysql"
_DBI_ID = re.compile(r"^db-[A-Z0-9]+$")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) that ``fn`` is refused with; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded with {answer!r}")


def _await_instance(rds, instance: str, want: str | None, budget_s: float = 1200.0) -> None:
    """Poll the instance with backoff until its status is ``want`` (None: gone); raise past budget."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            status = rds.describe_db_instances(DBInstanceIdentifier=instance)["DBInstances"][0][
                "DBInstanceStatus"
            ]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBInstanceNotFound":
                raise
            status = None
        if status == want:
            return
        if status in ("failed", "incompatible-parameters", "storage-full"):
            raise AssertionError(f"instance reached {status!r} while waiting for {want!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {status!r} after {budget_s:.0f}s, wanted {want!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _monitored_instance(ctx) -> str:
    """A MySQL instance of this check's own with Performance Insights on; returns its DbiResourceId."""
    rds = ctx.client("rds")
    instance = ctx.unique_name("pivocab-")
    subnets = f"{instance}-net"
    labels = [{"Key": "check", "Value": CHECK}]

    def _remove() -> None:
        try:
            rds.delete_db_instance(
                DBInstanceIdentifier=instance, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBInstanceNotFound":
                raise
        _await_instance(rds, instance, None, budget_s=840.0)
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=subnets)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBSubnetGroupNotFoundFault":
                raise

    ctx.on_cleanup(_remove)
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnets,
        DBSubnetGroupDescription="performance insights vocabulary",
        SubnetIds=ctx.network().subnet_ids,
        Tags=labels,
    )
    rds.create_db_instance(
        DBInstanceIdentifier=instance,
        DBInstanceClass="db.t3.medium",
        Engine=_ENGINE,
        MasterUsername="vocabadmin",
        MasterUserPassword=secrets.token_hex(16),
        AllocatedStorage=20,
        StorageType="gp3",
        BackupRetentionPeriod=0,
        MultiAZ=False,
        PubliclyAccessible=False,
        EnablePerformanceInsights=True,
        DatabaseInsightsMode="advanced",
        PerformanceInsightsRetentionPeriod=465,
        DBSubnetGroupName=subnets,
        Tags=labels,
    )
    _await_instance(rds, instance, "available")
    dbi = rds.describe_db_instances(DBInstanceIdentifier=instance)["DBInstances"][0]["DbiResourceId"]
    assert _DBI_ID.match(dbi), f"expected a DbiResourceId shaped db-<id>, got {dbi!r}"
    return dbi


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An unknown metric type and a dimension group or dimension the engine does not support are
    each refused with InvalidArgumentException naming the valid values, while their legal
    neighbours on the same instance pass that validation.
    """
    dbi = _monitored_instance(ctx)
    pi = ctx.client("pi")
    src = {"ServiceType": "RDS", "Identifier": dbi}

    listed = pi.list_available_resource_metrics(**src, MetricTypes=["os", "db"])
    names = {m["Metric"] for m in listed["Metrics"]}
    foreign = sorted(n for n in names if not n.startswith(("os.", "db.")))
    assert not foreign, f"expected only os.* and db.* metrics for those types, got {foreign[:10]!r}"
    assert "os.general.numVCPUs" in names and any(n.startswith("db.") for n in names), (
        f"expected both requested types represented, os.general.numVCPUs among them, "
        f"got {len(names)} metrics: {sorted(names)[:10]!r}"
    )

    valid_types = "os, db, db.sql.stats, db.sql_tokenized.stats"
    got = _refusal(lambda: pi.list_available_resource_metrics(**src, MetricTypes=["osx"]))
    assert got == ("InvalidArgumentException", f"osx type is unknown. Valid values are: {valid_types}"), (
        f"expected the unknown metric type osx to be refused naming the valid types, got {got!r}"
    )
    # One unknown member refuses the whole request; the valid member does not rescue it.
    got = _refusal(lambda: pi.list_available_resource_metrics(**src, MetricTypes=["db", "osx"]))
    assert got == ("InvalidArgumentException", f"osx type is unknown. Valid values are: {valid_types}"), (
        f"expected db plus the unknown osx to be refused as a whole, got {got!r}"
    )

    group_refused = (
        "InvalidArgumentException",
        f"The specified group isn't supported. GetDimensionKeyDetails for engine {_ENGINE} "
        'supports only the db.sql dimension groups. Set Group to "db.sql", and try again.',
    )
    got = _refusal(
        lambda: pi.get_dimension_key_details(**src, Group="db.wait_event", GroupIdentifier="io-wait")
    )
    assert got == group_refused, f"expected db.wait_event to be refused as a group, got {got!r}"
    got = _refusal(
        lambda: pi.get_dimension_key_details(**src, Group="db.query", GroupIdentifier="io-wait")
    )
    assert got == group_refused, f"expected the DocumentDB group db.query to be refused, got {got!r}"

    got = _refusal(
        lambda: pi.get_dimension_key_details(
            **src, Group="db.sql", GroupIdentifier="io-wait", RequestedDimensions=["db.sql.tokenized_id"]
        )
    )
    assert got == (
        "InvalidArgumentException",
        f"The specified dimensions aren't supported. GetDimensionKeyDetails for engine {_ENGINE} "
        'supports only the [db.sql.statement] dimensions. Set RequestedDimensions to "[statement]" '
        'or "[db.sql.statement]", and try again.',
    ), f"expected db.sql.tokenized_id to be refused as a requested dimension, got {got!r}"

    # The legal group and dimension pass both checks and reach the key lookup, which knows no such id.
    got = _refusal(
        lambda: pi.get_dimension_key_details(
            **src, Group="db.sql", GroupIdentifier="io-wait", RequestedDimensions=["statement"]
        )
    )
    assert got == ("InvalidArgumentException", "This Key ID is not valid."), (
        f"expected db.sql with statement to pass group and dimension validation and stop at "
        f"the unknown key id, got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
