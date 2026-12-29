"""create-cluster-disabled-kms-key-rejected."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-disabled-kms-key-rejected"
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


def _key_state(ctx, kms, key_arn, want):
    """The key's state once it reads ``want``, polled within the run's time."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        state = kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"]
        if state == want or time.monotonic() > deadline:
            return state
        time.sleep(2)


def _disabled_refusal(kms, key_arn):
    """(code, message) of KMS refusing a data key from the key, retried while the disable lands."""
    delay = 1.0
    for _ in range(10):
        try:
            kms.generate_data_key(KeyId=key_arn, KeySpec="AES_256")
        except ClientError as exc:
            err = exc.response["Error"]
            return err.get("Code"), err.get("Message")
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("KMS still issued data keys from the key after it was disabled")


_DISABLED = (
    "ValidationException",
    "KMS Key is Disabled (Service: null; Status Code: 0; Error Code: null; Request ID: null; Proxy: null)",
)


def _accepted_once_enabled(client, subnets, name, request):
    """CreateCluster's answer, repeated a bounded number of times only while the service still
    reports the key disabled after KMS reads it enabled."""
    delay, attempts = 2.0, 1
    accepted, got = _create_in_served_zones(client, subnets, clusterName=name, **request)
    while got == _DISABLED and attempts < 16:
        time.sleep(delay)
        delay, attempts = min(delay * 2, 30.0), attempts + 1
        accepted, got = _create_in_served_zones(client, subnets, clusterName=name, **request)
    return accepted, got


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster refuses a disabled customer key and grants itself nothing on it; once the key
    is enabled again the identical request is accepted, so only the key state blocked the cluster.

    Reference: https://docs.aws.amazon.com/documentdb/latest/devguide/elastic-encryption.html
    """
    elastic = ctx.client("docdb-elastic")
    kms = ctx.client("kms")
    ec2 = ctx.client("ec2")
    net = ctx.network()

    key = kms.create_key(
        Description=f"sim2real {CHECK}",
        Tags=[{"TagKey": k, "TagValue": v} for k, v in _TAG.items()],
    )["KeyMetadata"]
    ctx.on_cleanup(_key_cleanup(kms, key["KeyId"]))
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{key['KeyId']}", key["Arn"]), (
        f"unexpected key ARN shape {key['Arn']!r}"
    )

    kms.disable_key(KeyId=key["Arn"])
    state = _key_state(ctx, kms, key["Arn"], "Disabled")
    assert state == "Disabled", f"the key should read Disabled, got {state!r}"
    # KMS itself refuses the key before the cluster is asked to use it.
    own = _disabled_refusal(kms, key["Arn"])
    assert own == ("DisabledException", f"{key['Arn']} is disabled."), (
        f"KMS should refuse a data key from the disabled key, got {own!r}"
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
        kmsKeyId=key["Arn"],
        tags=dict(_TAG),
    )
    name = ctx.unique_name("sim2real-xsvc-off-").lower()
    ctx.on_cleanup(_cluster_cleanup(elastic, name))
    accepted, got = _create_in_served_zones(elastic, net.subnets, clusterName=name, **request)
    assert accepted is None, f"CreateCluster accepted a disabled key: {accepted!r}"
    assert got == _DISABLED, f"CreateCluster with a disabled key: expected the disabled-key refusal, got {got!r}"

    assert _cluster_named(elastic, name) is None, (
        "a refused CreateCluster still left a cluster under the requested name"
    )
    leftover = kms.list_grants(KeyId=key["Arn"])["Grants"]
    assert leftover == [], f"the refused CreateCluster still left grants on the key: {leftover!r}"

    kms.enable_key(KeyId=key["Arn"])
    state = _key_state(ctx, kms, key["Arn"], "Enabled")
    assert state == "Enabled", f"the re-enabled key should read Enabled, got {state!r}"
    data_key = kms.generate_data_key(KeyId=key["Arn"], KeySpec="AES_256")
    assert data_key["KeyId"] == key["Arn"] and len(data_key["Plaintext"]) == 32, (
        f"the re-enabled key should issue a 32-byte data key, got key {data_key['KeyId']!r}"
    )

    # The identical request on the re-enabled key is now accepted.
    accepted, got = _accepted_once_enabled(elastic, net.subnets, name, request)
    assert got is None, f"CreateCluster with the re-enabled key was refused: {got!r}"
    assert accepted["cluster"]["clusterName"] == name and accepted["cluster"]["status"] in ("CREATING", "ACTIVE"), (
        f"the accepted cluster should be {name!r} and creating, got {accepted['cluster']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
