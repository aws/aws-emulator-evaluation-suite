"""storage-config-kms-grant-removed-on-disassociate."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "storage-config-kms-grant-removed-on-disassociate"
GROUP = "storage-encryption"
SERVICES = ["connect", "kms"]

_RESOURCE_TYPE = "CALL_RECORDINGS"
_ACTIVE_BUDGET_S = 300.0
_GRANT_BUDGET_S = 180.0
_GONE_BUDGET_S = 300.0
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
#: AssociationId is documented only by its length, 1 to 100 characters.
_ASSOCIATION_ID = r"\S{1,100}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``: the resource's own ``not_found`` codes mean it is gone,
    and any other failed delete raises.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raises if it
    is still present when ``budget_s`` runs out.
    """
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 30.0))


def _remove_instance(connect, instance_id: str) -> None:
    """DeleteInstance, retried with backoff while the instance still settles, then wait for 404."""
    delay = 2.0
    for attempt in range(10):
        try:
            connect.delete_instance(InstanceId=instance_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 30.0)
    deadline = time.monotonic() + _GONE_BUDGET_S
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still readable {_GONE_BUDGET_S}s after DeleteInstance")
        time.sleep(2)


def _grants_to(kms, key_id: str, principal: str) -> list:
    """Every grant on ``key_id`` whose grantee is ``principal``."""
    found = []
    for page in kms.get_paginator("list_grants").paginate(KeyId=key_id):
        found.extend(g for g in page["Grants"] if g.get("GranteePrincipal") == principal)
    return found


def _associations(connect, instance_id: str) -> list:
    found = []
    for page in connect.get_paginator("list_instance_storage_configs").paginate(
        InstanceId=instance_id, ResourceType=_RESOURCE_TYPE
    ):
        found.extend(page["StorageConfigs"])
    return found


def _until(ctx, read, done, budget_s: float, what: str):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + _cap(ctx, budget_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s; last read {value!r}")
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """Associating a KMS-encrypted S3 recording store grants the instance's service role use of
    the key, and disassociating that store removes the grant from the key again.

    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/key-management.html
    """
    connect = ctx.client("connect")
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")
    tag_value = ctx.unique_name("sim2real-xsvc-")

    key_arn = kms.create_key(
        Description="sim2real-xsvc recording store key",
        Tags=[{"TagKey": "sim2real", "TagValue": tag_value}],
    )["KeyMetadata"]["Arn"]
    # Registered first, so it runs last: after the instance that may still hold a grant is gone.
    ctx.on_cleanup(
        _teardown(lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7),
                  "NotFoundException")
    )
    assert re.fullmatch(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}", key_arn
    ), f"CreateKey returned an Arn of length {len(key_arn)} that is not this account's key ARN"
    partition = key_arn.split(":")[1]

    bucket = ctx.unique_name("sim2real-xsvc-kg-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": tag_value}]})

    alias = ctx.unique_name("sim2real-xsvc-kg-").lower()
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/connect/{alias}"))
    instance_id = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=alias,
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": tag_value},
    )["Id"]
    ctx.on_cleanup(lambda: _remove_instance(connect, instance_id))
    assert re.fullmatch(_UUID, instance_id), (
        f"CreateInstance returned an Id of length {len(instance_id)} that is not a UUID"
    )

    instance = _until(
        ctx,
        lambda: connect.describe_instance(InstanceId=instance_id)["Instance"],
        lambda i: i["InstanceStatus"] != "CREATION_IN_PROGRESS",
        _ACTIVE_BUDGET_S,
        "instance leaving CREATION_IN_PROGRESS",
    )
    assert instance["InstanceStatus"] == "ACTIVE", (
        f"instance ended {instance['InstanceStatus']!r}, expected 'ACTIVE'"
    )
    service_role = instance["ServiceRole"]
    assert re.fullmatch(
        rf"arn:{partition}:iam::{ctx.account}:role/aws-service-role/connect\.amazonaws\.com/"
        r"AWSServiceRoleForAmazonConnect_\w+",
        service_role,
    ), "ServiceRole is not this account's Amazon Connect service-linked role ARN"

    before = _grants_to(kms, key_arn, service_role)
    assert before == [], f"a fresh key already held {len(before)} grant(s) for the instance role"

    association_id = connect.associate_instance_storage_config(
        InstanceId=instance_id,
        ResourceType=_RESOURCE_TYPE,
        StorageConfig={
            "StorageType": "S3",
            "S3Config": {
                "BucketName": bucket,
                "BucketPrefix": "recordings",
                "EncryptionConfig": {"EncryptionType": "KMS", "KeyId": key_arn},
            },
        },
    )["AssociationId"]
    assert re.fullmatch(_ASSOCIATION_ID, association_id), (
        f"AssociateInstanceStorageConfig returned an AssociationId of length {len(association_id)}"
    )

    stored = _until(
        ctx, lambda: _associations(connect, instance_id), lambda v: len(v) == 1,
        _GRANT_BUDGET_S, "the storage association listing",
    )
    assert stored[0]["AssociationId"] == association_id, (
        f"listed association differs from the one created: {stored[0]['AssociationId']!r}"
    )
    assert stored[0]["S3Config"]["EncryptionConfig"]["KeyId"] == key_arn, (
        f"listed association names key {stored[0]['S3Config']['EncryptionConfig']!r}"
    )

    grants = _until(
        ctx, lambda: _grants_to(kms, key_arn, service_role), lambda v: len(v) == 1,
        _GRANT_BUDGET_S, "a grant on the key for the instance's service role",
    )
    operations = set(grants[0]["Operations"])
    assert {"Encrypt", "Decrypt"} <= operations, (
        f"the instance role's grant allows {sorted(operations)!r}, without Encrypt and Decrypt"
    )

    connect.disassociate_instance_storage_config(
        InstanceId=instance_id, AssociationId=association_id, ResourceType=_RESOURCE_TYPE
    )

    _until(
        ctx, lambda: _associations(connect, instance_id), lambda v: v == [],
        _GRANT_BUDGET_S, "the storage association leaving the listing",
    )
    _until(
        ctx, lambda: _grants_to(kms, key_arn, service_role), lambda v: v == [],
        _GRANT_BUDGET_S, "the instance role's grant leaving the key",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
