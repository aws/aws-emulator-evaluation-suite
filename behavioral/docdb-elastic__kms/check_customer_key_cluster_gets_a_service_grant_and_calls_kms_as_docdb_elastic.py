"""customer-key-cluster-gets-a-service-grant-and-calls-kms-as-docdb-elastic."""
from __future__ import annotations

import json
import re
import secrets
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "customer-key-cluster-gets-a-service-grant-and-calls-kms-as-docdb-elastic"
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
        CidrBlock="10.72.0.0/16",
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
            CidrBlock=f"10.72.{i}.0/24",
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


def _delete_cluster_until_gone(ctx, client, arn):
    """Delete an elastic cluster, retrying while it is busy, and wait until it is gone."""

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
        raise AssertionError("the cluster was still present at the deletion deadline")

    return _run


_TRANSIENT = {"CREATING", "UPDATING", "MODIFYING", "STARTING"}


def _cap_s(ctx, cap_s, margin_s=60.0):
    """A wait's bound: ``cap_s``, held inside the runner's remaining time less ``margin_s``."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - margin_s))


def _await_active(ctx, client, arn):
    """Poll GetCluster until the cluster is ACTIVE; any non-transient status fails at once."""
    deadline = time.monotonic() + _cap_s(ctx, 1500.0, 700.0)
    pause = 2.0
    while True:
        cluster = client.get_cluster(clusterArn=arn)["cluster"]
        if cluster["status"] == "ACTIVE":
            return cluster
        if cluster["status"] not in _TRANSIENT:
            raise AssertionError(f"cluster reached {cluster['status']!r} instead of ACTIVE")
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster still {cluster['status']!r} at the wait's deadline")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _service_grants(kms, key_arn, grantee):
    """The key's grants whose grantee is ``grantee``, paged to the end."""
    found, marker = [], None
    while True:
        page = kms.list_grants(KeyId=key_arn, **({"Marker": marker} if marker else {}))
        found += [g for g in page["Grants"] if g.get("GranteePrincipal") == grantee]
        marker = page.get("NextMarker")
        if not page.get("Truncated") or not marker:
            return found


def _kms_calls_by(trail, key_arn, since, invoker):
    """Names of KMS events on ``key_arn`` since ``since`` that ``invoker`` made, paged to the end."""
    names, token = set(), None
    while True:
        page = trail.lookup_events(
            LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": key_arn}],
            StartTime=since,
            **({"NextToken": token} if token else {}),
        )
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            if (
                record.get("eventSource") == "kms.amazonaws.com"
                and record.get("userIdentity", {}).get("invokedBy") == invoker
                and "errorCode" not in record
            ):
                names.add(record["eventName"])
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An elastic cluster made with a customer managed key reports that key, holds a KMS grant whose
    grantee is the Regional docdb-elastic principal, and its CreateGrant, DescribeKey,
    GenerateDataKey and Decrypt calls on the key reach CloudTrail as invoked by docdb-elastic.

    Reference: https://docs.aws.amazon.com/documentdb/latest/devguide/elastic-encryption.html
    """
    kms = ctx.client("kms")
    ec2 = ctx.client("ec2")
    trail = ctx.client("cloudtrail")
    elastic = ctx.client("docdb-elastic")

    key_arn = kms.create_key(
        Description="sim2real elastic cluster key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _retire_key(kms, k))
    key_form = rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}"
    assert re.fullmatch(key_form, key_arn), f"expected a KMS key ARN in this account and Region, got {key_arn!r}"
    subnets, group = _own_network(ctx, ec2)

    since = datetime.now(timezone.utc) - timedelta(minutes=2)
    name = ctx.unique_name("sim2real-xsvc-ec-").lower()
    cluster = elastic.create_cluster(
        clusterName=name,
        authType="PLAIN_TEXT",
        adminUserName="sim2realadmin",
        adminUserPassword="Aa1" + secrets.token_hex(12),
        shardCapacity=2,
        shardCount=1,
        shardInstanceCount=1,
        subnetIds=subnets,
        vpcSecurityGroupIds=[group],
        kmsKeyId=key_arn,
        tags={"sim2real": CHECK},
    )["cluster"]
    arn = cluster["clusterArn"]
    ctx.on_cleanup(_delete_cluster_until_gone(ctx, elastic, arn))
    shape = rf"arn:{key_arn.split(':')[1]}:docdb-elastic:{re.escape(ctx.region)}:{ctx.account}:cluster/[^/:]+"
    assert re.fullmatch(shape, arn), (
        f"expected an elastic cluster ARN in this account and Region, got {arn!r}"
    )

    active = _await_active(ctx, elastic, arn)
    assert active["kmsKeyId"] == key_arn, (
        f"expected the cluster to report the customer managed key, got {active['kmsKeyId']!r}"
    )

    grantee = f"docdb-elastic.{ctx.region}.amazonaws.com"
    grants = _service_grants(kms, key_arn, grantee)
    assert grants, f"expected a grant on the key for {grantee}, found none"
    ops = set().union(*(g["Operations"] for g in grants))
    needed = {"CreateGrant", "Decrypt", "DescribeKey", "GenerateDataKey", "GenerateDataKeyWithoutPlaintext"}
    assert needed <= ops, f"expected the service grant to allow {sorted(needed)}, got {sorted(ops)}"
    retiring = {g.get("RetiringPrincipal") for g in grants}
    assert retiring == {grantee}, f"expected {grantee} to retire its own grants, got {sorted(map(str, retiring))}"

    invoker = "docdb-elastic.amazonaws.com"
    expected = {"CreateGrant", "Decrypt", "DescribeKey", "GenerateDataKey"}
    # CloudTrail delivers management events about five minutes after the call, not within a bound
    deadline = time.monotonic() + _cap_s(ctx, 900.0, 600.0)
    pause = 2.0
    while True:
        seen = _kms_calls_by(trail, key_arn, since, invoker)
        if expected <= seen:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"expected KMS events {sorted(expected)} invoked by {invoker}, saw {sorted(seen)}"
            )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
