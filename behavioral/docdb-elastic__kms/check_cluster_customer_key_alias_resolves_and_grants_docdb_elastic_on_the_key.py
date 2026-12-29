"""cluster-customer-key-alias-resolves-and-grants-docdb-elastic-on-the-key."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-customer-key-alias-resolves-and-grants-docdb-elastic-on-the-key"
GROUP = "encryption"
SERVICES = ["docdb-elastic", "kms"]

_OWNER = "elasticowner"
_TAG = {"sim2real": CHECK}


def _key_cleanup(kms, key_id):
    """Schedule the key's deletion at the shortest window; a key already pending deletion is done."""

    def _undo():
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code == "KMSInvalidStateException":
                state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
                if state == "PendingDeletion":
                    return
            raise

    return _undo


def _group_cleanup(ec2, group_id):
    """Delete the security group, waiting out interfaces a deleted cluster still holds."""

    def _undo():
        delay = 2.0
        for attempt in range(10):
            try:
                ec2.delete_security_group(GroupId=group_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "InvalidGroup.NotFound":
                    return
                if code != "DependencyViolation" or attempt == 9:
                    raise
            time.sleep(delay)
            delay = min(delay * 2, 60.0)

    return _undo


def _cluster_named(client, name):
    """The ARN of the elastic cluster called ``name``, or None, paging the whole listing."""
    for page in client.get_paginator("list_clusters").paginate():
        for item in page.get("clusters", []):
            if item["clusterName"] == name:
                return item["clusterArn"]
    return None


def _cluster_cleanup(client, name):
    """Remove a cluster of this name should one exist, waiting until AWS reports it gone."""

    def _undo():
        arn = _cluster_named(client, name)
        if arn is None:
            return
        deadline = time.monotonic() + 1500.0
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
        while time.monotonic() < deadline:
            try:
                client.get_cluster(clusterArn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)
        raise AssertionError("an elastic cluster created by this check was still present at the teardown deadline")

    return _undo


def _create_in_served_zones(client, subnets, **request):
    """CreateCluster across the network's zones, leaving out each zone the service names as not
    supported; returns the final answer as (response, None) or (None, (code, message))."""
    zones = dict(subnets)
    while True:
        try:
            return client.create_cluster(subnetIds=list(zones.values()), **request), None
        except ClientError as exc:
            err = exc.response["Error"]
            code, message = err.get("Code"), err.get("Message") or ""
        unserved = [z for z in zones if message == f"Availability zone {z} is not supported."]
        if code != "ValidationException" or not unserved or len(zones) <= 2:
            return None, (code, message)
        del zones[unserved[0]]


_WAITING = {"CREATING", "UPDATING", "MODIFYING", "MAINTENANCE", "STARTING"}
#: The grant operations the guide says a customer key must allow elastic clusters.
_NEEDED = {"CreateGrant", "DescribeKey", "Decrypt", "GenerateDataKey"}


def _poll(ctx, read, done, what, cap_s):
    """Read until ``done`` holds, backing off from 2 s to 30 s; raises naming the last answer."""
    left = ctx.time_left()
    deadline = time.monotonic() + (cap_s if left is None else max(5.0, min(cap_s, left - 120.0)))
    delay = 2.0
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in time; last read {last!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 30.0)


def _service_grants(kms, key_arn, grantee):
    """Every grant on the key whose grantee is ``grantee``, across all pages."""
    found = []
    for page in kms.get_paginator("list_grants").paginate(KeyId=key_arn):
        found.extend(g for g in page["Grants"] if g.get("GranteePrincipal") == grantee)
    return found


def _status(client, arn):
    """The cluster's status, or GONE once AWS reports it not found."""
    try:
        return client.get_cluster(clusterArn=arn)["cluster"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An elastic cluster created with a customer key named by its alias records the key's ARN
    and holds a KMS grant for the elastic clusters service with the operations it needs, which
    the service retires once the cluster is deleted.

    Reference: https://docs.aws.amazon.com/documentdb/latest/devguide/elastic-encryption.html
    """
    elastic = ctx.client("docdb-elastic")
    kms = ctx.client("kms")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    grantee = f"docdb-elastic.{ctx.region}.amazonaws.com"

    key = kms.create_key(
        Description=f"sim2real {CHECK}",
        Tags=[{"TagKey": k, "TagValue": v} for k, v in _TAG.items()],
    )["KeyMetadata"]
    ctx.on_cleanup(_key_cleanup(kms, key["KeyId"]))
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{key['KeyId']}", key["Arn"]), (
        f"unexpected key ARN shape {key['Arn']!r}"
    )
    alias = "alias/" + ctx.unique_name("sim2real-xsvc-elastic-")
    kms.create_alias(AliasName=alias, TargetKeyId=key["KeyId"])
    ctx.on_cleanup(lambda a=alias: _drop_alias(kms, a))
    assert _service_grants(kms, key["Arn"], grantee) == [], "a fresh key should hold no grant yet"

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-sg-"),
        Description="sim2real elastic cluster group, no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": k, "Value": v} for k, v in _TAG.items()]}],
    )["GroupId"]
    ctx.on_cleanup(_group_cleanup(ec2, group_id))

    name = ctx.unique_name("sim2real-xsvc-cmk-").lower()
    ctx.on_cleanup(_cluster_cleanup(elastic, name))
    accepted, refusal = _create_in_served_zones(
        elastic,
        net.subnets,
        clusterName=name,
        authType="PLAIN_TEXT",
        adminUserName=_OWNER,
        adminUserPassword="Pw" + secrets.token_hex(12),
        shardCapacity=2,
        shardCount=1,
        shardInstanceCount=1,
        vpcSecurityGroupIds=[group_id],
        kmsKeyId=alias,
        tags=dict(_TAG),
    )
    assert refusal is None, f"CreateCluster with a usable customer key alias was refused: {refusal!r}"
    created = accepted["cluster"]
    arn = created["clusterArn"]
    assert re.fullmatch(rf"arn:[^:]+:docdb-elastic:{re.escape(ctx.region)}:{ctx.account}:cluster/[0-9a-f-]+", arn), (
        f"unexpected cluster ARN shape {arn!r}"
    )
    assert created["status"] in ("CREATING", "ACTIVE"), f"a new cluster reads {created['status']!r}"

    status = _poll(ctx, lambda: _status(elastic, arn), lambda s: s not in _WAITING, "the cluster turning ACTIVE", 1800.0)
    assert status == "ACTIVE", f"the cluster should end ACTIVE, got {status!r}"
    cluster = elastic.get_cluster(clusterArn=arn)["cluster"]
    assert cluster["kmsKeyId"] == key["Arn"], (
        f"the cluster should record the key ARN the alias names, got {cluster['kmsKeyId']!r}"
    )

    # At KMS: the service granted itself the key, retirable by the same service principal.
    grants = _poll(ctx, lambda: _service_grants(kms, key["Arn"], grantee), bool, "a grant to the service", 300.0)
    for grant in grants:
        ops = set(grant["Operations"])
        assert _NEEDED <= ops, f"the service's grant lacks {sorted(_NEEDED - ops)!r}: {sorted(ops)!r}"
        assert grant.get("RetiringPrincipal") == grantee, (
            f"the grant should be retirable by {grantee!r}, got {grant.get('RetiringPrincipal')!r}"
        )
        assert grant["KeyId"] == key["Arn"], f"the grant names key {grant['KeyId']!r}"

    _poll(ctx, lambda: _delete_once(elastic, arn), bool, "DeleteCluster being accepted", 600.0)
    gone = _poll(ctx, lambda: _status(elastic, arn), lambda s: s == "GONE", "the cluster disappearing", 1800.0)
    assert gone == "GONE", f"the deleted cluster still reads {gone!r}"
    remaining = _poll(ctx, lambda: _service_grants(kms, key["Arn"], grantee), lambda g: g == [],
                      "the service's grant being retired", 900.0)
    assert remaining == [], f"grants to the service outlived the cluster: {remaining!r}"


def _delete_once(client, arn):
    """True once DeleteCluster is accepted or the cluster is already gone; False while it is busy."""
    try:
        client.delete_cluster(clusterArn=arn)
        return True
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "ResourceNotFoundException":
            return True
        if code == "ConflictException":
            return False
        raise


def _drop_alias(kms, alias):
    """Delete the alias; an alias already gone is done."""
    try:
        kms.delete_alias(AliasName=alias)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
