"""get-resource-metrics-answers-every-query-whatever-the-token."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from behavioral_harness import tags

CHECK = "get-resource-metrics-answers-every-query-whatever-the-token"
GROUP = "pagination"
SERVICES = ["pi"]

# Matches the modelled NextToken pattern, but no query ever handed it out.
FORGED = "Zm9yZ2VkLW1ldHJpY3MtcGFnZS10b2tlbi0wMDAx"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """GetResourceMetrics at MaxResults=1 answers both queried metrics in one response with no
    NextToken, and a NextToken it never issued returns the same series over the same window."""
    dbi = _source_instance(ctx)
    pi = ctx.client("pi")
    end = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    query = {
        "ServiceType": "RDS",
        "Identifier": dbi,
        "MetricQueries": [{"Metric": "db.load.avg"}, {"Metric": "db.load.max"}],
        "StartTime": end - timedelta(minutes=10),
        "EndTime": end,
        "PeriodInSeconds": 60,
        "MaxResults": 1,
    }

    plain = pi.get_resource_metrics(**query)
    keys = sorted(m["Key"]["Metric"] for m in plain["MetricList"])
    assert keys == ["db.load.avg", "db.load.max"], f"MaxResults=1 answered metrics {keys!r}"
    assert "NextToken" not in plain, "a response holding every queried metric carried a NextToken"

    forged = pi.get_resource_metrics(**query, NextToken=FORGED)
    forged_keys = sorted(m["Key"]["Metric"] for m in forged["MetricList"])
    assert forged_keys == keys, f"the forged NextToken answered metrics {forged_keys!r}, not {keys!r}"
    assert "NextToken" not in forged, "the forged NextToken's answer carried a NextToken"
    window = (plain["AlignedStartTime"], plain["AlignedEndTime"])
    forged_window = (forged["AlignedStartTime"], forged["AlignedEndTime"])
    assert forged_window == window, f"the forged NextToken moved the window to {forged_window!r}"
    assert forged["Identifier"] == plain["Identifier"] == dbi, (
        "the answers do not name the queried source"
    )


# Provisioning wait, and the teardown's longest wait for the instance to be deleted.
_PROVISION_BUDGET_S = 1500.0
_DELETE_BUDGET_S = 900.0


def _pause(delay: float) -> float:
    """Sleep ``delay`` seconds and return the next, doubled up to 30 s."""
    import time as _t

    _t.sleep(delay)
    return min(delay * 2, 30.0)


def _source_instance(ctx) -> str:
    """Launch a private MySQL instance with Performance Insights on, owned by this check.

    Registers its teardown first and returns the instance's DbiResourceId once it is available.
    """
    import secrets
    import time
    from botocore.exceptions import ClientError

    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    name = ctx.unique_name("sim2real-pi-src-")
    labels = [{"Key": "sim2real", "Value": name}]
    group_id = ec2.create_security_group(
        GroupName=f"{name}-nsg",
        Description="sim2real performance insights source, no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": labels}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retire_source(rds, ec2, name, group_id))
    rds.create_db_subnet_group(
        DBSubnetGroupName=f"{name}-sng",
        DBSubnetGroupDescription="sim2real performance insights source",
        SubnetIds=net.subnet_ids,
        Tags=labels,
    )
    rds.create_db_instance(
        DBInstanceIdentifier=name,
        DBInstanceClass="db.t3.medium",
        Engine="mysql",
        MasterUsername="piadmin",
        MasterUserPassword=secrets.token_hex(16),
        AllocatedStorage=20,
        StorageType="gp2",
        BackupRetentionPeriod=0,
        MultiAZ=False,
        PubliclyAccessible=False,
        EnablePerformanceInsights=True,
        PerformanceInsightsRetentionPeriod=7,
        DBSubnetGroupName=f"{name}-sng",
        VpcSecurityGroupIds=[group_id],
        Tags=labels,
    )
    wait_s = min(_PROVISION_BUDGET_S, (ctx.time_left() or _PROVISION_BUDGET_S) - 600.0)
    limit = time.monotonic() + wait_s
    delay, seen = 2.0, None
    while True:
        try:
            seen = rds.describe_db_instances(DBInstanceIdentifier=name)["DBInstances"][0]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBInstanceNotFound":
                raise
        state = (seen or {}).get("DBInstanceStatus")
        if state == "available":
            break
        if state in ("failed", "incompatible-parameters", "incompatible-network", "storage-full"):
            raise AssertionError(f"the source instance stopped in state {state!r}")
        if time.monotonic() > limit:
            raise AssertionError(f"the source instance was still {state!r} at its deadline")
        delay = _pause(delay)
    assert seen.get("PerformanceInsightsEnabled") is True, (
        f"PerformanceInsightsEnabled on the source was {seen.get('PerformanceInsightsEnabled')!r}"
    )
    return seen["DbiResourceId"]


def _retire_source(rds, ec2, name: str, group_id: str) -> None:
    """Delete the instance and wait until it is gone, then its subnet group and security group.

    Each step runs; a step that fails is raised at the end with the others.
    """
    import time
    from botocore.exceptions import ClientError

    def until_gone(remove, read, missing, busy, budget):
        stop = time.monotonic() + budget
        delay, removed = 2.0, False
        while True:
            try:
                if not removed:
                    remove()
                    removed = True
                read()
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == missing:
                    return
                if code not in busy:
                    raise
            if time.monotonic() > stop:
                raise TimeoutError(f"still present after {budget} s")
            delay = _pause(delay)

    def interfaces_released():
        stop = time.monotonic() + 180
        delay = 2.0
        while ec2.describe_network_interfaces(
            Filters=[{"Name": "group-id", "Values": [group_id]}]
        )["NetworkInterfaces"]:
            if time.monotonic() > stop:
                raise TimeoutError("network interfaces still attached after 180 s")
            delay = _pause(delay)

    steps = [
        lambda: until_gone(
            lambda: rds.delete_db_instance(
                DBInstanceIdentifier=name, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
            ),
            lambda: rds.describe_db_instances(DBInstanceIdentifier=name),
            "DBInstanceNotFound", {"InvalidDBInstanceState"}, _DELETE_BUDGET_S,
        ),
        interfaces_released,
        lambda: until_gone(
            lambda: rds.delete_db_subnet_group(DBSubnetGroupName=f"{name}-sng"),
            lambda: rds.describe_db_subnet_groups(DBSubnetGroupName=f"{name}-sng"),
            "DBSubnetGroupNotFoundFault", {"InvalidDBSubnetGroupStateFault"}, 120,
        ),
        lambda: until_gone(
            lambda: ec2.delete_security_group(GroupId=group_id),
            lambda: ec2.describe_security_groups(GroupIds=[group_id]),
            "InvalidGroup.NotFound", {"DependencyViolation"}, 180,
        ),
    ]
    errors = []
    for step in steps:
        try:
            step()
        except Exception as exc:  # noqa: BLE001 - every step runs; all failures raise below
            errors.append(repr(exc))
    if errors:
        raise RuntimeError("source teardown failed: " + "; ".join(errors))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
