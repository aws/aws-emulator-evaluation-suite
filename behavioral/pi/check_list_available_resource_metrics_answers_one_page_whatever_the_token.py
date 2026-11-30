"""list-available-resource-metrics-answers-one-page-whatever-the-token."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "list-available-resource-metrics-answers-one-page-whatever-the-token"
GROUP = "pagination"
SERVICES = ["pi"]

# Matches the modelled NextToken pattern, but no listing ever handed it out.
FORGED = "c2ltMnJlYWwtbmV2ZXItaXNzdWVkLXRva2Vu"


def _names(pi, dbi: str, **extra) -> tuple[list[str], str | None]:
    """The db metric names one ListAvailableResourceMetrics call returns, and its NextToken."""
    resp = pi.list_available_resource_metrics(
        ServiceType="RDS", Identifier=dbi, MetricTypes=["db"], **extra
    )
    return [m["Metric"] for m in resp["Metrics"]], resp.get("NextToken")


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListAvailableResourceMetrics returns a source's whole db catalog in one page with no NextToken,
    whether MaxResults is below the catalog size or a NextToken it never issued is sent."""
    import time

    dbi = _source_instance(ctx)
    pi = ctx.client("pi")

    # The catalog of a source that just became available can still grow: settle on two equal reads.
    stop = time.monotonic() + 300
    delay, before = 2.0, None
    while True:
        whole, token = _names(pi, dbi)
        if whole and sorted(whole) == before:
            break
        if time.monotonic() > stop:
            raise AssertionError(f"the db catalog never settled; last read had {len(whole)} names")
        before = sorted(whole)
        delay = _pause(delay)
    assert token is None, "an unbounded listing carried a NextToken"
    assert len(whole) == len(set(whole)), f"the catalog repeats names: {whole!r}"
    assert len(whole) > 25, f"only {len(whole)} db metrics: {whole!r}"

    small, small_token = _names(pi, dbi, MaxResults=2)
    assert small_token is None, f"MaxResults=2 carried a NextToken after {len(small)} names"
    assert sorted(small) == sorted(whole), (
        f"MaxResults=2 returned {len(small)} names, missing {sorted(set(whole) - set(small))!r}"
    )

    forged, forged_token = _names(pi, dbi, NextToken=FORGED)
    assert forged_token is None, "the forged NextToken's answer carried a NextToken"
    assert sorted(forged) == sorted(whole), (
        f"the forged NextToken returned {len(forged)} names, not the {len(whole)} of the catalog"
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
