"""create-cluster-with-missing-kms-alias-rejected."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-with-missing-kms-alias-rejected"
GROUP = "encryption"
SERVICES = ["docdb-elastic", "kms"]

_EC2_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _gone_ok(undo, *gone_codes):
    """A cleanup calling ``undo``; only the resource's own not-found codes count as done."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _retire_key(kms, key_id):
    """Schedule the key's deletion; a key KMS already reads as PendingDeletion is done."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _delete_after_enis(ec2, delete, filter_name, value, budget_s=600.0):
    """Delete a network resource once no interface remains in it, backing off on DependencyViolation."""

    def _run():
        deadline = time.monotonic() + budget_s
        pause = 2.0
        for _ in range(10):
            enis = ec2.describe_network_interfaces(
                Filters=[{"Name": filter_name, "Values": [value]}]
            )["NetworkInterfaces"]
            if not enis:
                try:
                    delete()
                    return
                except ClientError as exc:
                    code = exc.response["Error"]["Code"]
                    if code.endswith(".NotFound"):
                        return
                    if code != "DependencyViolation" or time.monotonic() > deadline:
                        raise
            elif time.monotonic() > deadline:
                raise AssertionError(f"{len(enis)} interface(s) still in {value} after {budget_s}s")
            time.sleep(pause)
            pause = min(pause * 2, 60.0)
        delete()

    return _run


def _own_network(ctx, ec2):
    """A VPC with two subnets in two available zones and a security group, all deleted in cleanup."""
    vpc = ec2.create_vpc(
        CidrBlock="10.71.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _EC2_TAGS}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone_ok(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"expected two available zones in {ctx.region}, got {zones!r}"
    subnets = []
    for i, zone in enumerate(zones[:2]):
        subnet = ec2.create_subnet(
            VpcId=vpc,
            CidrBlock=f"10.71.{i}.0/24",
            AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": _EC2_TAGS}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            _delete_after_enis(ec2, lambda s=subnet: ec2.delete_subnet(SubnetId=s), "subnet-id", subnet)
        )
        subnets.append(subnet)
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-sg-"),
        Description="sim2real elastic cluster group",
        VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _EC2_TAGS}],
    )["GroupId"]
    ctx.on_cleanup(
        _delete_after_enis(ec2, lambda g=group: ec2.delete_security_group(GroupId=g), "group-id", group)
    )
    return subnets, group


def _cluster_names(client):
    """Every elastic cluster name the account lists, paged to the end."""
    names, token = set(), None
    while True:
        page = client.list_clusters(**({"nextToken": token} if token else {}))
        names.update(c["clusterName"] for c in page.get("clusters", []))
        token = page.get("nextToken")
        if not token:
            return names


def _delete_cluster_until_gone(ctx, client, arn):
    """Delete an elastic cluster, retrying while it is still busy, and wait until it is gone."""

    def _run():
        left = ctx.time_left()
        deadline = time.monotonic() + (1500.0 if left is None else max(60.0, left - 10.0))
        pause = 2.0
        while True:
            try:
                client.delete_cluster(clusterArn=arn)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "ConflictException" or time.monotonic() > deadline:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)
        pause = 2.0
        while time.monotonic() < deadline:
            try:
                client.get_cluster(clusterArn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)
        raise AssertionError("the accepted cluster was still present at the cleanup deadline")

    return _run


_IN_PROGRESS = {"CREATING", "UPDATING", "MODIFYING", "STARTING"}


def _wait_active(ctx, client, arn):
    """Poll GetCluster until ACTIVE, bounded inside the runner's time; any settled other status fails."""
    left = ctx.time_left()
    budget_s = 1500.0 if left is None else max(5.0, min(1500.0, left - 700.0))
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        cluster = client.get_cluster(clusterArn=arn)["cluster"]
        if cluster["status"] == "ACTIVE":
            return cluster
        if cluster["status"] not in _IN_PROGRESS:
            raise AssertionError(f"control cluster settled at {cluster['status']!r}, not ACTIVE")
        if time.monotonic() > deadline:
            raise AssertionError(f"control cluster still {cluster['status']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _create(elastic, subnets, group, name, kms_key):
    """CreateCluster at the smallest size in the check's own network, encrypted with ``kms_key``."""
    return elastic.create_cluster(
        clusterName=name,
        authType="PLAIN_TEXT",
        adminUserName="sim2realadmin",
        adminUserPassword="Aa1" + secrets.token_hex(12),
        shardCapacity=2,
        shardCount=1,
        shardInstanceCount=1,
        subnetIds=subnets,
        vpcSecurityGroupIds=[group],
        kmsKeyId=kms_key,
        tags={"sim2real": CHECK},
    )["cluster"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster naming a KMS alias that does not exist is refused before any cluster exists,
    while the identical request naming the alias of an existing key is accepted and the cluster
    reaches ACTIVE encrypted with the key the alias resolves to.

    Reference: https://docs.aws.amazon.com/documentdb/latest/devguide/elastic-encryption.html
    """
    kms = ctx.client("kms")
    ec2 = ctx.client("ec2")
    elastic = ctx.client("docdb-elastic")

    key = kms.create_key(
        Description="sim2real elastic cluster key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = key["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _retire_key(kms, k))
    key_form = rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}"
    assert re.fullmatch(key_form, key_arn), f"expected a KMS key ARN in this account and Region, got {key_arn!r}"
    alias = "alias/" + ctx.unique_name("sim2real-xsvc-elastic-")
    kms.create_alias(AliasName=alias, TargetKeyId=key_arn)
    ctx.on_cleanup(_gone_ok(lambda a=alias: kms.delete_alias(AliasName=a), "NotFoundException"))
    subnets, group = _own_network(ctx, ec2)

    resolved = kms.describe_key(KeyId=alias)["KeyMetadata"]["Arn"]
    assert resolved == key_arn, f"expected the alias to resolve to the created key, got {resolved!r}"

    control = _create(elastic, subnets, group, ctx.unique_name("sim2real-xsvc-ec-").lower(), alias)
    ctx.on_cleanup(_delete_cluster_until_gone(ctx, elastic, control["clusterArn"]))
    cluster_form = rf"arn:[^:]+:docdb-elastic:{re.escape(ctx.region)}:{ctx.account}:cluster/[^/:]+"
    assert re.fullmatch(cluster_form, control["clusterArn"]), (
        f"expected an elastic cluster ARN in this account and Region, got {control['clusterArn']!r}"
    )
    active = _wait_active(ctx, elastic, control["clusterArn"])
    assert active["kmsKeyId"] == key_arn, (
        f"expected the control cluster to report the key its alias names, got {active['kmsKeyId']!r}"
    )

    missing = alias + "-absent"
    try:
        kms.describe_key(KeyId=missing)
        raise AssertionError(f"expected KMS to report {missing} absent, but it resolved")
    except ClientError as exc:
        kms_err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    missing_arn = f"arn:{key_arn.split(':')[1]}:kms:{ctx.region}:{ctx.account}:{missing}"
    assert kms_err == ("NotFoundException", f"Alias {missing_arn} is not found."), (
        f"expected KMS NotFoundException for the absent alias, got {kms_err!r}"
    )

    name = ctx.unique_name("sim2real-xsvc-ec-").lower()
    try:
        accepted = _create(elastic, subnets, group, name, missing)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(_delete_cluster_until_gone(ctx, elastic, accepted["clusterArn"]))
        raise AssertionError(f"expected CreateCluster with alias {missing} to be refused, got {accepted!r}")
    # AWS relays the KMS refusal with KMS's request id, which no API returns to the caller
    head = (
        f"Alias {missing_arn} is not found. (Service: AWSKMS; Status Code: 400; "
        "Error Code: NotFoundException; Request ID: "
    )
    assert got[0] == "ValidationException" and got[1].startswith(head) and got[1].endswith(
        "; Proxy: null)"
    ), f"expected the absent alias to be refused as a KMS NotFoundException, got {got!r}"

    assert name not in _cluster_names(elastic), f"the refused cluster {name} is listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
