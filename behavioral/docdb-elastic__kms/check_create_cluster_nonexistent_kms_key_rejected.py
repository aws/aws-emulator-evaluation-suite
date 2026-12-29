"""create-cluster-nonexistent-kms-key-rejected."""
from __future__ import annotations

import re
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-nonexistent-kms-key-rejected"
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
    """Delete the security group, waiting out the endpoint interfaces a deleted cluster still
    holds for several minutes after it is gone."""

    def _undo():
        deadline = time.monotonic() + 900.0
        delay = 2.0
        while True:
            try:
                ec2.delete_security_group(GroupId=group_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "InvalidGroup.NotFound":
                    return
                if code != "DependencyViolation" or time.monotonic() > deadline:
                    raise
            time.sleep(delay)
            delay = min(delay * 2, 30.0)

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


def _refused(call):
    """(code, message) of the refusal ``call`` raises; an accepted call fails the check."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but was accepted: {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster refuses a kmsKeyId naming a key KMS does not hold, and no cluster appears,
    while the same request naming a key the caller holds is accepted.

    Reference: https://docs.aws.amazon.com/documentdb/latest/devguide/elastic-encryption.html
    """
    elastic = ctx.client("docdb-elastic")
    kms = ctx.client("kms")
    ec2 = ctx.client("ec2")
    net = ctx.network()

    real = kms.create_key(
        Description=f"sim2real {CHECK}",
        Tags=[{"TagKey": k, "TagValue": v} for k, v in _TAG.items()],
    )["KeyMetadata"]
    ctx.on_cleanup(_key_cleanup(kms, real["KeyId"]))
    partition = real["Arn"].split(":")[1]
    assert real["Arn"] == f"arn:{partition}:kms:{ctx.region}:{ctx.account}:key/{real['KeyId']}", (
        f"unexpected key ARN shape {real['Arn']!r}"
    )

    # At KMS: a key this check owns describes as an enabled symmetric key.
    described = kms.describe_key(KeyId=real["Arn"])["KeyMetadata"]
    assert (described["KeyState"], described["KeySpec"]) == ("Enabled", "SYMMETRIC_DEFAULT"), (
        f"the check's own key should be an enabled symmetric key, got {described!r}"
    )

    missing = f"arn:{partition}:kms:{ctx.region}:{ctx.account}:key/{uuid.uuid4()}"
    kms_refusal = _refused(lambda: kms.describe_key(KeyId=missing))
    assert kms_refusal == ("NotFoundException", f"Key '{missing}' does not exist"), (
        f"KMS should report the made-up key missing, got {kms_refusal!r}"
    )

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-sg-"),
        Description="sim2real elastic cluster group, no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": k, "Value": v} for k, v in _TAG.items()]}],
    )["GroupId"]
    ctx.on_cleanup(_group_cleanup(ec2, group_id))

    request = dict(
        authType="PLAIN_TEXT",
        adminUserName=_OWNER,
        adminUserPassword="Pw" + secrets.token_hex(12),
        shardCapacity=2,
        shardCount=1,
        shardInstanceCount=1,
        vpcSecurityGroupIds=[group_id],
        tags=dict(_TAG),
    )

    # The positive control: the same request naming the check's own key is accepted.
    control = ctx.unique_name("sim2real-xsvc-okkey-").lower()
    ctx.on_cleanup(_cluster_cleanup(elastic, control))
    accepted, got = _create_in_served_zones(
        elastic, net.subnets, clusterName=control, kmsKeyId=real["Arn"], **request
    )
    assert got is None, f"CreateCluster with the check's own enabled key was refused: {got!r}"
    assert accepted["cluster"]["clusterName"] == control and accepted["cluster"]["status"] in ("CREATING", "ACTIVE"), (
        f"the accepted cluster should be {control!r} and creating, got {accepted['cluster']!r}"
    )

    name = ctx.unique_name("sim2real-xsvc-nokey-").lower()
    ctx.on_cleanup(_cluster_cleanup(elastic, name))
    accepted, got = _create_in_served_zones(
        elastic, net.subnets, clusterName=name, kmsKeyId=missing, **request
    )
    assert accepted is None, f"CreateCluster accepted a key KMS does not hold: {accepted!r}"
    code, message = got
    # The refusal relays KMS's own answer, wrapped around a KMS request id no call returns.
    head = f"Key '{missing}' does not exist (Service: AWSKMS; Status Code: 400; Error Code: NotFoundException; Request ID: "
    tail = "; Proxy: null)"
    assert code == "ValidationException" and message.startswith(head) and message.endswith(tail), (
        f"CreateCluster with a key KMS does not hold: expected ValidationException relaying KMS "
        f"NotFoundException, got {got!r}"
    )
    request_id = message[len(head):-len(tail)]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", request_id), (
        f"the relayed KMS request id should be a UUID, got {request_id!r}"
    )

    assert _cluster_named(elastic, name) is None, (
        "a refused CreateCluster still left a cluster under the requested name"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
