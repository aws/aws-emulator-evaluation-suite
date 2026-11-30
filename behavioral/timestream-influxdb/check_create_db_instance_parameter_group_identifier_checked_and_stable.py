"""create-db-instance-parameter-group-identifier-checked-and-stable."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-db-instance-parameter-group-identifier-checked-and-stable"
GROUP = "parameter-group-validation"
SERVICES = ["timestream-influxdb"]

# Parameter groups have no delete operation, so every run attaches the same one.
_SHARED_GROUP_NAME = "sim2real-influx-instpg-shared"
_BUSY = ("CREATING", "UPDATING", "MODIFYING", "REBOOTING", "MAINTENANCE", "RESTORING",
         "UPDATING_INSTANCE_TYPE",
         "UPDATING_DEPLOYMENT_TYPE")


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c4",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """CreateDbInstance with an unknown dbParameterGroupIdentifier fails with
    ResourceNotFoundException and its exact message and leaves no instance; with a real group
    it succeeds, and the group id and exact ARN read the same before and after a reboot."""
    influx = ctx.client("timestream-influxdb")
    subnets, sg_id = _instance_network(ctx)
    group_id = _shared_group_id(influx)

    def launch(name, pg_id):
        return influx.create_db_instance(
            name=name,
            password=secrets.token_hex(12),
            dbInstanceType="db.influx.medium",
            dbStorageType="InfluxIOIncludedT1",
            allocatedStorage=20,
            deploymentType="SINGLE_AZ",
            vpcSubnetIds=subnets,
            vpcSecurityGroupIds=[sg_id],
            dbParameterGroupIdentifier=pg_id,
            tags={"sim2real": CHECK},
        )

    bogus_name = ctx.unique_name("sim2real-instpg-bad-")
    try:
        stray = launch(bogus_name, "nosuchgroup" + secrets.token_hex(8))
    except ClientError as exc:
        seen = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        want = ("ResourceNotFoundException", "The parameter group with id does not exist")
        assert seen == want, f"unknown parameter group: expected {want!r}, got {seen!r}"
    else:
        ctx.on_cleanup(lambda: _remove_instance(ctx, influx, stray["id"]))
        raise AssertionError(f"CreateDbInstance with an unknown parameter group returned {stray!r}")

    good_name = ctx.unique_name("sim2real-instpg-ok-")
    made = launch(good_name, group_id)
    instance_id = made["id"]
    ctx.on_cleanup(lambda: _remove_instance(ctx, influx, instance_id))
    assert made["status"] == "CREATING", (
        f"CreateDbInstance should answer status CREATING, got {made['status']!r}"
    )

    # The same listing shows the accepted instance and not the refused one.
    names = _all_instance_names(influx)
    assert (good_name in names, bogus_name in names) == (True, False), (
        f"ListDbInstances: expected {good_name!r} present and {bogus_name!r} absent, "
        f"got present={good_name in names}, refused present={bogus_name in names}"
    )

    want_arn = (
        f"arn:{_partition(ctx)}:timestream-influxdb:{ctx.region}:{ctx.account}"
        f":db-instance/{instance_id}"
    )
    before = _until_idle(ctx, influx, instance_id)
    assert (before["status"], before["dbParameterGroupIdentifier"], before["arn"]) == (
        "AVAILABLE", group_id, want_arn
    ), (
        f"after create: expected AVAILABLE, group {group_id!r}, arn {want_arn!r}; got "
        f"{(before['status'], before.get('dbParameterGroupIdentifier'), before.get('arn'))!r}"
    )

    rebooted = influx.reboot_db_instance(identifier=instance_id)
    assert rebooted["status"] == "REBOOTING", (
        f"RebootDbInstance should answer status REBOOTING, got {rebooted['status']!r}"
    )
    after = _until_idle(ctx, influx, instance_id)
    assert (after["status"], after["dbParameterGroupIdentifier"], after["arn"]) == (
        "AVAILABLE", group_id, want_arn
    ), (
        f"after reboot: expected AVAILABLE, group {group_id!r}, arn {want_arn!r}; got "
        f"{(after['status'], after.get('dbParameterGroupIdentifier'), after.get('arn'))!r}"
    )


def _shared_group_id(influx):
    """Id of the one parameter group every run uses, created on first use."""
    found = _group_named(influx, _SHARED_GROUP_NAME)
    if found is not None:
        return found
    try:
        return influx.create_db_parameter_group(
            name=_SHARED_GROUP_NAME,
            description="parameter group shared by instance parameter-group checks",
            tags={"sim2real": "shared"},
        )["id"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ConflictException":
            raise
    found = _group_named(influx, _SHARED_GROUP_NAME)
    assert found is not None, f"{_SHARED_GROUP_NAME} conflicted on create but is not listed"
    return found


def _group_named(influx, name):
    token = None
    while True:
        page = influx.list_db_parameter_groups(maxResults=100, **({"nextToken": token} if token else {}))
        for item in page.get("items", []):
            if item["name"] == name:
                return item["id"]
        token = page.get("nextToken")
        if not token:
            return None


def _all_instance_names(influx):
    names = set()
    token = None
    while True:
        page = influx.list_db_instances(maxResults=100, **({"nextToken": token} if token else {}))
        names.update(row["name"] for row in page.get("items", []))
        token = page.get("nextToken")
        if not token:
            return names


def _partition(ctx):
    """The caller's partition, taken from its own ARN."""
    return ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]


def _instance_network(ctx):
    """Two subnets of the run's network and a fresh security group in it."""
    ec2 = ctx.client("ec2")
    net = ctx.network()
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-instpg-sg-"),
        Description="instance parameter-group check",
        VpcId=net.vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["GroupId"]

    def drop_sg():
        # Network interfaces of a deleted instance can hold the group for a while.
        def attempt():
            try:
                ec2.delete_security_group(GroupId=sg_id)
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "DependencyViolation":
                    return False
                if code != "InvalidGroup.NotFound":
                    raise
            return True

        _until(ctx, attempt, bool, cap_s=900.0, step_s=30.0, what=f"security group {sg_id} deleted")

    ctx.on_cleanup(drop_sg)
    return net.subnet_ids[:2], sg_id


def _read(influx, instance_id):
    try:
        return influx.get_db_instance(identifier=instance_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _until_idle(ctx, influx, instance_id):
    """GetDbInstance once the instance has left every in-progress status."""
    return _until(
        ctx, lambda: influx.get_db_instance(identifier=instance_id),
        lambda row: row["status"] not in _BUSY,
        cap_s=2400.0, step_s=30.0, what=f"instance {instance_id} out of {_BUSY}",
    )


def _remove_instance(ctx, influx, instance_id):
    """Delete the instance once it accepts a delete, then wait until it no longer reads back."""
    current = _until(
        ctx, lambda: _read(influx, instance_id),
        lambda row: row is None or row["status"] not in _BUSY,
        cap_s=2400.0, step_s=30.0, what=f"instance {instance_id} deletable",
    )
    if current is not None and current["status"] not in ("DELETING", "DELETED"):
        try:
            influx.delete_db_instance(identifier=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _until(
        ctx, lambda: _read(influx, instance_id),
        lambda row: row is None or row["status"] == "DELETED",
        cap_s=1800.0, step_s=20.0, what=f"instance {instance_id} deleted",
    )


def _budget_s(ctx, cap_s):
    """A wait's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own cap, ended a wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _until(ctx, read, ok, *, cap_s, step_s, what):
    """Call read() until ok(value) holds and return value; raise when the wait runs out."""
    limit = _budget_s(ctx, cap_s)
    end = time.monotonic() + limit
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= end:
            if _budget_spent(ctx):
                raise TimeoutError(f"{what}: the run budget ended first; not graded")
            raise AssertionError(f"{what}: not reached in {limit:.0f}s (latest: {value!r})")
        time.sleep(step_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
