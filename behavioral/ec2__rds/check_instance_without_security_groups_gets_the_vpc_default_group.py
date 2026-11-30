"""instance-without-security-groups-gets-the-vpc-default-group."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-without-security-groups-gets-the-vpc-default-group"
GROUP = "networking"
SERVICES = ['ec2', 'rds']


# ===== helpers (self-contained) =====
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)


def _poll(fn, pred, *, timeout_s, interval_s=5):
    """Call fn() on a timer until pred() accepts its value or the deadline passes, whichever first."""
    deadline = time.monotonic() + timeout_s
    val = fn()
    while not pred(val):
        if time.monotonic() >= deadline:
            return val
        time.sleep(interval_s)
        val = fn()
    return val


def _instance(rds, inst_id):
    """The matching DescribeDBInstances record, or None once RDS stops listing this id."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _wait_instance_available(rds, inst_id, *, timeout_s=1500.0):
    """Block until the instance's status is 'available', then hand back that describe record."""
    inst = _poll(lambda: _instance(rds, inst_id),
                 lambda i: i is not None and i.get("DBInstanceStatus") == "available",
                 timeout_s=timeout_s, interval_s=2)
    assert inst is not None, f"instance {inst_id} disappeared before reaching 'available'"
    assert inst["DBInstanceStatus"] == "available", (
        f"instance {inst_id} was still {inst['DBInstanceStatus']!r} after {timeout_s}s, "
        f"not 'available'")
    return inst


def _delete_instance(rds, inst_id):
    """Best-effort teardown: delete an instance with no final snapshot, retrying busy states."""
    deadline = time.monotonic() + 1500.0
    while True:
        try:
            rds.delete_db_instance(DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True,
                                   DeleteAutomatedBackups=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBInstanceNotFound":
                return
            if code != "InvalidDBInstanceState" or time.monotonic() >= deadline:
                raise
            if (_instance(rds, inst_id) or {}).get("DBInstanceStatus") in (None, "deleting"):
                break
            time.sleep(2)
    _poll(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1500.0, interval_s=2)


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=1500.0, interval_s=2):
    """Delete a group, retrying while a resource that is being deleted still uses it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in busy_codes or time.monotonic() >= deadline:
                raise
            time.sleep(interval_s)


def _network_db_subnet_group(ctx, client) -> str:
    """Build a subnet group spanning the run's shared VPC; torn down once no instance needs it."""
    name = ctx.unique_name("sim2real-net-dbsg-")
    client.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real default-security-group subnets",
        SubnetIds=ctx.network().subnet_ids,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )
    ctx.on_cleanup(
        lambda: _delete_when_released(
            lambda: client.delete_db_subnet_group(DBSubnetGroupName=name),
            ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState"),
            ("DBSubnetGroupNotFoundFault",),
        )
    )
    return name
# ----- setup helpers above; the check body follows -----


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An instance created without VpcSecurityGroupIds is attached to the default security group of
    its subnet group's VPC, a group EC2 can describe.
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    vpc_id = ctx.network().vpc_id
    default = ec2.describe_security_groups(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "group-name", "Values": ["default"]}])[
        "SecurityGroups"]
    assert len(default) == 1, f"VPC {vpc_id} default security groups: {default!r}"
    inst_id = ctx.unique_name("sim2real-behav-inst-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, Engine="postgres", DBInstanceClass="db.t3.micro",
        AllocatedStorage=20, MasterUsername=_USER, MasterUserPassword=_PASS,
        BackupRetentionPeriod=0, DeletionProtection=False, Tags=_TAGS,
        DBSubnetGroupName=_network_db_subnet_group(ctx, rds),
        PubliclyAccessible=False,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))
    inst = _wait_instance_available(rds, inst_id)
    attached = [g["VpcSecurityGroupId"] for g in inst["VpcSecurityGroups"]]
    assert attached == [default[0]["GroupId"]], (
        f"instance security groups {attached!r}; the VPC default group is {default[0]['GroupId']!r}")
    described = ec2.describe_security_groups(GroupIds=attached)["SecurityGroups"]
    assert [g["VpcId"] for g in described] == [vpc_id], f"EC2 describes the attached group as {described!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
