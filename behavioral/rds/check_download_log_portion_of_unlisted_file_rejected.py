"""download-log-portion-of-unlisted-file-rejected."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "download-log-portion-of-unlisted-file-rejected"
GROUP = "log-files"
SERVICES = ["rds"]


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until(read, done, what: str, budget_s: float, pause_s: float = 2.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)
        pause_s = min(pause_s * 2, 15.0)


def _assert_portion(portion: dict, name: str, when: str) -> None:
    """A download of a non-empty listed file returns its text and a pending-data flag."""
    data = portion.get("LogFileData")
    assert isinstance(data, str) and data != "", (
        f"downloading listed file {name!r} {when} returned no log text: {portion!r}"
    )
    assert isinstance(portion.get("AdditionalDataPending"), bool), (
        f"downloading listed file {name!r} {when} gave no AdditionalDataPending flag: {portion!r}"
    )


def _instance_gone(rds, ident: str, budget_s: float) -> None:
    """Wait until DescribeDBInstances answers DBInstanceNotFound for ``ident``."""

    def read():
        try:
            return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0][
                "DBInstanceStatus"
            ]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBInstanceNotFound":
                return None
            raise

    _until(read, lambda s: s is None, f"deletion of {ident}", budget_s)


def _network(ctx, ec2, rds, label: str) -> str:
    """A private VPC with two subnets in two zones and a DB subnet group over them."""
    tag = [{"Key": "sim2real", "Value": label}, {"Key": "Name", "Value": label}]
    vpc = ec2.create_vpc(
        CidrBlock="10.61.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z.get("ZoneType", "availability-zone") == "availability-zone"
    )
    assert len(zones) >= 2, f"a DB subnet group needs two zones; {ctx.region} offered {zones!r}"
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(
            VpcId=vpc,
            CidrBlock=f"10.61.{i * 16}.0/20",
            AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            _teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")
        )
        subnets.append(sid)
    rds.create_db_subnet_group(
        DBSubnetGroupName=label,
        DBSubnetGroupDescription="sim2real log file refusal",
        SubnetIds=subnets,
        Tags=[{"Key": "sim2real", "Value": label}],
    )
    ctx.on_cleanup(
        _teardown(
            lambda: rds.delete_db_subnet_group(DBSubnetGroupName=label),
            "DBSubnetGroupNotFoundFault",
        )
    )
    return label


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A log file name the instance never listed is refused with DBLogFileNotFoundFault, while a
    name DescribeDBLogFiles lists downloads, before and after the refusal.
    """
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    label = ctx.unique_name("sim2real-logref-")
    group = _network(ctx, ec2, rds, label)

    rds.create_db_instance(
        DBInstanceIdentifier=label,
        Engine="postgres",
        DBInstanceClass="db.t4g.micro",
        AllocatedStorage=20,
        MasterUsername="sim2real",
        MasterUserPassword=secrets.token_hex(16),
        DBSubnetGroupName=group,
        PubliclyAccessible=False,
        MultiAZ=False,
        BackupRetentionPeriod=0,
        Tags=[{"Key": "sim2real", "Value": label}],
    )

    def _delete_instance() -> None:
        try:
            rds.delete_db_instance(
                DBInstanceIdentifier=label, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBInstanceNotFound":
                raise
        _instance_gone(rds, label, 1200.0)

    ctx.on_cleanup(_delete_instance)

    _until(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=label)["DBInstances"][0][
            "DBInstanceStatus"
        ],
        lambda s: s == "available",
        f"instance {label} available",
        min(1500.0, _wait_budget(ctx, 400.0)),
    )

    files = _until(
        lambda: rds.describe_db_log_files(DBInstanceIdentifier=label)["DescribeDBLogFiles"],
        lambda fs: any(f.get("Size", 0) > 0 for f in fs),
        f"a non-empty log file listed for {label}",
        300.0,
    )
    listed = [f["LogFileName"] for f in files]
    real = max(files, key=lambda f: f.get("Size", 0))["LogFileName"]
    first = rds.download_db_log_file_portion(
        DBInstanceIdentifier=label, LogFileName=real, NumberOfLines=10
    )
    _assert_portion(first, real, "before the refusal")

    missing = f"error/{label}.log"
    assert missing not in listed, f"the made-up name {missing!r} is listed: {listed!r}"
    got = _refusal(
        lambda: rds.download_db_log_file_portion(
            DBInstanceIdentifier=label, LogFileName=missing, NumberOfLines=10
        )
    )
    code, message = got
    assert (
        code == "DBLogFileNotFoundFault"
        and message.startswith("DBLog File: ")
        and message.endswith(" is not found on the DB instance")
    ), f"downloading an unlisted file answered {got!r}"

    after = [
        f["LogFileName"]
        for f in rds.describe_db_log_files(DBInstanceIdentifier=label)["DescribeDBLogFiles"]
    ]
    assert real in after and missing not in after, (
        f"after the refusal the listing is {after!r}; expected {real!r} and not {missing!r}"
    )
    again = rds.download_db_log_file_portion(
        DBInstanceIdentifier=label, LogFileName=real, NumberOfLines=10
    )
    _assert_portion(again, real, "after the refusal")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
