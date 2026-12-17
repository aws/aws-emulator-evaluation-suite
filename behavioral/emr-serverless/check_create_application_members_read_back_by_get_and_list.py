"""create-application-members-read-back-by-get-and-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-application-members-read-back-by-get-and-list"
GROUP = "relation"
SERVICES = ["emr-serverless"]

_RELEASE = "emr-7.13.0"
_SUMMARY_FIELDS = (
    "architecture", "arn", "createdAt", "name", "releaseLabel", "state", "stateDetails", "type",
    "updatedAt",
)


def _drop(emrs, app_id: str) -> None:
    """Delete the application and wait until it is gone, so its key and network can go after it."""
    try:
        emrs.delete_application(applicationId=app_id)
        deadline = time.monotonic() + 45.0
        while emrs.get_application(applicationId=app_id)["application"]["state"] != "TERMINATED":
            if time.monotonic() > deadline:
                raise AssertionError("application not TERMINATED within 45s of its delete")
            time.sleep(2)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _ignore_missing(call, missing: str) -> None:
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != missing:
            raise


def _disk_key(ctx) -> str:
    """A symmetric KMS key of the check's own, scheduled for deletion once the application is gone."""
    kms = ctx.client("kms")
    key = kms.create_key(
        Description=ctx.unique_name("sim2real-emrs-disk-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _ignore_missing(
        lambda: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7), "NotFoundException"))
    return key["Arn"]


def _network(ctx) -> tuple[str, str]:
    """A VPC with one subnet and one security group, each tagged and deleted after the application."""
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-emrs-net-")
    marks = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]
    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": marks}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _ignore_missing(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.71.1.0/24",
        TagSpecifications=[{"ResourceType": "subnet", "Tags": marks}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _ignore_missing(
        lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    group_id = ec2.create_security_group(
        GroupName=name, Description=name, VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marks}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _ignore_missing(
        lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound"))
    return subnet_id, group_id


def _settled(emrs, app_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        app = emrs.get_application(applicationId=app_id)["application"]
        if app["state"] != "CREATING":
            return app
        if time.monotonic() > deadline:
            raise AssertionError(f"application still CREATING after {budget_s:.0f}s")
        time.sleep(2)


def _listed(emrs, app_id: str, state: str, budget_s: float) -> dict:
    """The ListApplications item for ``app_id`` once it is listed in ``state``, every page read."""
    deadline = time.monotonic() + budget_s
    while True:
        pages = emrs.get_paginator("list_applications").paginate(states=[state])
        found = [a for p in pages for a in p["applications"] if a["id"] == app_id]
        if found:
            return found[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"application not listed under {state!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetApplication returns each capacity, configuration, network and disk-encryption member
    CreateApplication set with the value it was given, and the ListApplications item for the same
    application agrees with GetApplication on each summary field.
    """
    emrs = ctx.client("emr-serverless")
    left = ctx.time_left()
    left = 600.0 if left is None else left
    key_arn = _disk_key(ctx)
    subnet_id, group_id = _network(ctx)
    name = ctx.unique_name("sim2real-emrs-rel-")
    sent = {
        "diskEncryptionConfiguration": {
            "encryptionKeyArn": key_arn, "encryptionContext": {"purpose": "worker-disk"},
        },
        "networkConfiguration": {"subnetIds": [subnet_id], "securityGroupIds": [group_id]},
        "architecture": "ARM64",
        "autoStartConfiguration": {"enabled": False},
        "autoStopConfiguration": {"enabled": True, "idleTimeoutMinutes": 9},
        "initialCapacity": {
            "Driver": {"workerCount": 1, "workerConfiguration": {"cpu": "2 vCPU", "memory": "4 GB", "disk": "20 GB"}},
        },
        "maximumCapacity": {"cpu": "8 vCPU", "memory": "32 GB", "disk": "200 GB"},
        "interactiveConfiguration": {
            "studioEnabled": False, "livyEndpointEnabled": True, "sessionEnabled": False,
        },
        "jobLevelCostAllocationConfiguration": {"enabled": True},
        "monitoringConfiguration": {"managedPersistenceMonitoringConfiguration": {"enabled": True}},
        "runtimeConfiguration": [
            {"classification": "spark-defaults", "properties": {"spark.sql.shuffle.partitions": "7"}},
        ],
        "schedulerConfiguration": {"queueTimeoutMinutes": 45, "maxConcurrentRuns": 3},
        "tags": {"sim2real": CHECK, "relation": "create"},
    }
    created = emrs.create_application(
        name=name, releaseLabel=_RELEASE, type="SPARK",
        clientToken=ctx.unique_name("sim2real-create-"), **sent,
    )
    app_id = created["applicationId"]
    ctx.on_cleanup(lambda a=app_id: _drop(emrs, a))
    assert re.fullmatch(r"[0-9a-z]+", app_id), f"applicationId {app_id!r} is not [0-9a-z]+"
    arn = created["arn"]
    assert re.fullmatch(
        rf"arn:aws[a-zA-Z0-9-]*:emr-serverless:{re.escape(ctx.region)}:{ctx.account}:/applications/"
        rf"{re.escape(app_id)}",
        arn,
    ), f"CreateApplication answered an ARN of an unexpected form: {arn!r}"
    assert created.get("name") == name, f"CreateApplication answered name {created.get('name')!r}"

    app = _settled(emrs, app_id, max(30.0, min(180.0, left - 120.0)))
    assert app["state"] == "CREATED", f"application settled in {app['state']!r}, not CREATED"
    assert (app["applicationId"], app["arn"], app["name"]) == (app_id, arn, name), (
        f"GetApplication identity is {(app['applicationId'], app['arn'], app['name'])!r}"
    )
    # The engine type is sent upper case and read back in its display form.
    assert (app["releaseLabel"], app["type"]) == (_RELEASE, "Spark"), (
        f"GetApplication release/type is {(app['releaseLabel'], app['type'])!r}; sent {_RELEASE!r}, 'SPARK'"
    )
    differ = {m: (v, app.get(m)) for m, v in sent.items() if app.get(m) != v}
    assert differ == {}, f"GetApplication members differ from what was set (sent, read): {differ!r}"

    item = _listed(emrs, app_id, "CREATED", max(30.0, min(120.0, left - 120.0)))
    fresh = emrs.get_application(applicationId=app_id)["application"]
    apart = {f: (item.get(f), fresh.get(f)) for f in _SUMMARY_FIELDS if item.get(f) != fresh.get(f)}
    assert apart == {}, f"ListApplications and GetApplication disagree (list, get): {apart!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
