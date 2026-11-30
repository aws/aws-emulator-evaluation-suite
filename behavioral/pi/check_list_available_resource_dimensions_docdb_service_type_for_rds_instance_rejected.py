"""list-available-resource-dimensions-docdb-service-type-for-rds-instance-rejected."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-available-resource-dimensions-docdb-service-type-for-rds-instance-rejected"
GROUP = "negative-classes"
SERVICES = ["pi"]



def _refusal(fn):
    """(code, message) of the ClientError fn raises; a success raises, naming what came back."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got a success: {resp.get('MetricDimensions')!r}")


def _wait_available(rds, db_id, budget_s):
    """Poll the instance until it is available and return its description."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        found = rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0]
        if found["DBInstanceStatus"] == "available":
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"instance stayed {found['DBInstanceStatus']!r} for {budget_s}s"
            )
        # poll-interval: provisioning takes minutes, so the pause backs off from 2 s
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _drop_instance(rds, ec2, db_id, subnet_group, sg_id):
    """Delete the instance and wait until it is gone, then its subnet group and security group."""
    try:
        rds.delete_db_instance(
            DBInstanceIdentifier=db_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
    deadline = time.monotonic() + 840
    pause = 2.0
    while True:
        try:
            rds.describe_db_instances(DBInstanceIdentifier=db_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBInstanceNotFound":
                break
            raise
        if time.monotonic() > deadline:
            raise RuntimeError(f"instance {db_id} still present after 840s")
        # poll-interval: an instance delete takes minutes, so the pause backs off from 2 s
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)
    _delete_when_free(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnet_group),
        "DBSubnetGroupNotFoundFault", "InvalidDBSubnetGroupStateFault",
    )
    _delete_when_free(
        lambda: ec2.delete_security_group(GroupId=sg_id),
        "InvalidGroup.NotFound", "DependencyViolation",
    )


def _delete_when_free(undo, gone_code, busy_code):
    """Run undo, backing off while the deleted instance still holds it; other errors raise."""
    for attempt in range(8):
        try:
            undo()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone_code:
                return
            if code != busy_code or attempt == 7:
                raise
        # the instance's network interfaces detach shortly after it is gone
        time.sleep(2 ** attempt)


def _pi_instance(ctx, rds, ec2):
    """Describe a private PostgreSQL instance of this check's own with Performance Insights on."""
    net = ctx.network()
    db_id = ctx.unique_name("sim2real-behav-pidst-")
    marks = [{"Key": "sim2real", "Value": CHECK}]
    sg_id = ec2.create_security_group(
        GroupName=f"{db_id}-sg",
        Description="sim2real pi service type, no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marks}],
    )["GroupId"]
    subnet_group = f"{db_id}-net"
    ctx.on_cleanup(
        lambda: _drop_instance(rds, ec2, db_id, subnet_group, sg_id)
    )
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group,
        DBSubnetGroupDescription="sim2real pi service type",
        SubnetIds=net.subnet_ids,
        Tags=marks,
    )
    rds.create_db_instance(
        DBInstanceIdentifier=db_id,
        Engine="postgres",
        DBInstanceClass="db.t3.medium",
        AllocatedStorage=20,
        StorageType="gp3",
        MasterUsername="dimprobe",
        MasterUserPassword=secrets.token_hex(16),
        EnablePerformanceInsights=True,
        BackupRetentionPeriod=0,
        MultiAZ=False,
        PubliclyAccessible=False,
        DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id],
        Tags=marks,
    )
    return _wait_available(rds, db_id, 1200)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListAvailableResourceDimensions under ServiceType DOCDB for an RDS instance's identifier is
    refused with InvalidArgumentException naming the instance's engine; under RDS it is served.

    Reference: https://docs.aws.amazon.com/performance-insights/latest/APIReference/API_ListAvailableResourceDimensions.html
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    pi = ctx.client("pi")
    instance = _pi_instance(ctx, rds, ec2)
    dbi, engine = instance["DbiResourceId"], instance["Engine"]
    assert engine == "postgres", f"the instance reports engine {engine!r}, expected 'postgres'"

    served = pi.list_available_resource_dimensions(
        ServiceType="RDS", Identifier=dbi, Metrics=["db.load"]
    )["MetricDimensions"]
    assert [m["Metric"] for m in served] == ["db.load"], (
        f"under ServiceType RDS the instance should answer one db.load entry, got "
        f"{[m['Metric'] for m in served]!r}"
    )
    assert served[0]["Groups"], "under ServiceType RDS db.load answered no dimension groups"

    got = _refusal(lambda: pi.list_available_resource_dimensions(
        ServiceType="DOCDB", Identifier=dbi, Metrics=["db.load"]
    ))
    expected = ("InvalidArgumentException", f"The specified ServiceType is invalid for engine {engine}.")
    assert got == expected, (
        f"ServiceType DOCDB for an RDS {engine} instance should be refused as {expected!r}, got {got!r}"
    )

    again = pi.list_available_resource_dimensions(
        ServiceType="RDS", Identifier=dbi, Metrics=["db.load"]
    )["MetricDimensions"]
    assert [m["Metric"] for m in again] == ["db.load"], (
        f"after the refusal, ServiceType RDS should still answer db.load, got "
        f"{[m['Metric'] for m in again]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
