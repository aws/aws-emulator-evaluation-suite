"""storage-config-kms-association-without-create-grant-denied."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "storage-config-kms-association-without-create-grant-denied"
GROUP = "storage-encryption"
SERVICES = ["connect", "kms"]

_RESOURCE_TYPE = "CALL_RECORDINGS"
_ACTIVE_BUDGET_S = 300.0
_GRANT_BUDGET_S = 180.0
_GONE_BUDGET_S = 300.0
_POLICY_NAME = "storage-association"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
#: AssociationId is documented only by its length, 1 to 100 characters.
_ASSOCIATION_ID = r"\S{1,100}"
#: The code AssociateInstanceStorageConfig answers a caller that may not create the key's grant;
#: its message names the key as not found.
_DENIED_CODE = "ResourceNotFoundException"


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


def _error(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn()`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _caller_policy(partition: str, bucket: str, key_arn: str, instance_arn: str,
                   service_role: str, *, create_grant: bool) -> str:
    """The role's permissions for an S3 recording store; ``create_grant`` adds kms:CreateGrant."""
    key_actions = ["kms:DescribeKey", "kms:RetireGrant"]
    if create_grant:
        key_actions.append("kms:CreateGrant")
    statements = [
        {"Effect": "Allow",
         "Action": ["connect:AssociateInstanceStorageConfig", "connect:DescribeInstance",
                    "connect:ListInstanceStorageConfigs"],
         "Resource": instance_arn},
        {"Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:GetBucketAcl"],
         "Resource": f"arn:{partition}:s3:::{bucket}"},
        {"Effect": "Allow", "Action": ["s3:ListAllMyBuckets", "kms:ListAliases"], "Resource": "*"},
        {"Effect": "Allow", "Action": key_actions, "Resource": key_arn},
        {"Effect": "Allow", "Action": ["iam:PutRolePolicy", "iam:GetRolePolicy"],
         "Resource": service_role},
    ]
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _assume(sts, role_arn: str, session: str) -> dict:
    """Credentials for ``role_arn``, retried with backoff while the new trust policy propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


class _Listing:
    """A client and the recording stores it listed."""

    def __init__(self, client, listed: list):
        self.client, self.listed = client, listed


def _listed_by(client, instance_id: str) -> _Listing:
    return _Listing(client, _associations(client, instance_id))


def _associate(client, instance_id: str, bucket: str, key_arn: str) -> str:
    return client.associate_instance_storage_config(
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


def _dissociate(connect, instance_id: str, association_id: str) -> None:
    connect.disassociate_instance_storage_config(
        InstanceId=instance_id, AssociationId=association_id, ResourceType=_RESOURCE_TYPE
    )


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A caller allowed everything but kms:CreateGrant on the store's key is refused when it
    associates a KMS-encrypted S3 recording store (ResourceNotFoundException, nothing stored, no
    grant), and the same call succeeds and grants the instance role once kms:CreateGrant is added.

    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/key-management.html
    """
    connect = ctx.client("connect")
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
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

    bucket = ctx.unique_name("sim2real-xsvc-cg-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": tag_value}]})

    role_name = ctx.unique_name("sim2real-xsvc-cg-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
    }]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": tag_value}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert role_arn == f"arn:{partition}:iam::{ctx.account}:role/{role_name}", (
        "CreateRole returned an Arn that is not this account's role under the name sent"
    )

    alias = ctx.unique_name("sim2real-xsvc-cg-").lower()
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
    instance_arn = instance["Arn"]
    assert instance_arn == (
        f"arn:{partition}:connect:{ctx.region}:{ctx.account}:instance/{instance_id}"
    ), "DescribeInstance Arn is not this account's ARN for the instance created"
    service_role = instance["ServiceRole"]
    assert re.fullmatch(
        rf"arn:{partition}:iam::{ctx.account}:role/aws-service-role/connect\.amazonaws\.com/"
        r"AWSServiceRoleForAmazonConnect_\w+",
        service_role,
    ), "ServiceRole is not this account's Amazon Connect service-linked role ARN"

    def policy(create_grant: bool) -> str:
        return _caller_policy(partition, bucket, key_arn, instance_arn, service_role,
                              create_grant=create_grant)

    iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY_NAME,
                        PolicyDocument=policy(False))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=_POLICY_NAME),
        "NoSuchEntity"))

    def as_role():
        """A connect client on a new session of the role: a session assumed before its policy
        took effect keeps being denied, so each attempt assumes again."""
        return ctx.client("connect", creds=_assume(sts, role_arn, "storage-association"))

    # Positive control under the same identity: its connect permissions are in effect.
    limited = _retry_while_denied(lambda: _listed_by(as_role(), instance_id),
                                  "AccessDeniedException")
    assert limited.listed == [], (
        f"a fresh instance already lists {len(limited.listed)} recording store(s)"
    )

    code, message = _error(lambda: _associate(limited.client, instance_id, bucket, key_arn))
    assert code == _DENIED_CODE, f"expected {_DENIED_CODE!r}, got {code!r}: {message!r}"
    denied_message = f"KMS key not found : {key_arn}"
    assert message == denied_message, f"expected message {denied_message!r}, got {message!r}"

    after_refusal = _associations(connect, instance_id)
    assert after_refusal == [], (
        f"a refused association still left {len(after_refusal)} recording store(s) listed"
    )
    stray = _grants_to(kms, key_arn, service_role)
    assert stray == [], f"a refused association still left {len(stray)} grant(s) on the key"

    iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY_NAME,
                        PolicyDocument=policy(True))
    association_id = _retry_while_denied(
        lambda: _associate(as_role(), instance_id, bucket, key_arn), _DENIED_CODE)
    ctx.on_cleanup(_teardown(lambda: _dissociate(connect, instance_id, association_id),
                             "ResourceNotFoundException"))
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
    grants = _until(
        ctx, lambda: _grants_to(kms, key_arn, service_role), lambda v: len(v) == 1,
        _GRANT_BUDGET_S, "a grant on the key for the instance's service role",
    )
    operations = set(grants[0]["Operations"])
    assert {"Encrypt", "Decrypt"} <= operations, (
        f"the instance role's grant allows {sorted(operations)!r}, without Encrypt and Decrypt"
    )


def _retry_while_denied(fn, denied: str):
    """``fn()``, retried with backoff on ``denied`` while the role's policy propagates."""
    # IAM reports no point at which a policy is in effect; the bounded retry is what waits.
    delay = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != denied or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
