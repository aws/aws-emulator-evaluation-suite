"""list-available-resource-dimensions-metric-other-than-db-load-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-available-resource-dimensions-metric-other-than-db-load-rejected"
GROUP = "validation"
SERVICES = ["pi"]

ONLY_DB_LOAD = (
    "The specified isn't supported. ListAvailableResourceDimensions supports only the db.load "
    'metric. Set Metrics to ["db.load"], and try again.'
)


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success raises naming what came back."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted: {out.get('MetricDimensions')!r}")


def _groups(resp) -> dict[str, list[str]]:
    """Group name to its dimension identifiers, across every MetricDimensions entry."""
    return {
        g["Group"]: sorted(d["Identifier"] for d in g["Dimensions"])
        for md in resp["MetricDimensions"]
        for g in md["Groups"]
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListAvailableResourceDimensions refuses a Metrics list naming anything beside db.load, while
    db.load alone at MaxResults=1 lists every dimension group in one page with no NextToken."""
    dbi = _source_instance(ctx)
    pi = ctx.client("pi")
    base = {"ServiceType": "RDS", "Identifier": dbi}

    whole = pi.list_available_resource_dimensions(**base, Metrics=["db.load"])
    groups = _groups(whole)
    assert [md["Metric"] for md in whole["MetricDimensions"]] == ["db.load"], (
        f"db.load answered metrics {[md['Metric'] for md in whole['MetricDimensions']]!r}"
    )
    assert {"db.sql", "db.wait_event", "db.user", "db.host"} <= set(groups), (
        f"db.load listed groups {sorted(groups)!r}"
    )
    assert "NextToken" not in whole, "the unbounded answer carried a NextToken"

    got = _refusal(
        lambda: pi.list_available_resource_dimensions(**base, Metrics=["db.load", "db.sampledload"])
    )
    assert got == ("InvalidArgumentException", ONLY_DB_LOAD), f"a second metric answered {got!r}"

    one = pi.list_available_resource_dimensions(**base, Metrics=["db.load"], MaxResults=1)
    assert "NextToken" not in one, f"MaxResults=1 carried a NextToken after {sorted(_groups(one))!r}"
    assert _groups(one) == groups, (
        f"MaxResults=1 listed {sorted(_groups(one))!r}, not the {len(groups)} groups of db.load"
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
