"""delete-user-in-secondary-replica-region-rejected."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-user-in-secondary-replica-region-rejected"
GROUP = "multi-region"
SERVICES = ["cognito-idp"]

_NOT_IN_REGION = "This operation is not enabled in this region for this User Pool"
_NO_USER = "User does not exist."
_HAS_REPLICA = "Cannot delete user pool that has secondary replicas"


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _missing_ok(undo, *missing):
    """Run ``undo``; only the listed not-found codes count as already deleted."""
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return call


def _until(ctx, read, ok, what, cap_s):
    """Read until ``ok(value)``; reads first, backs off from 2 s, raises at the deadline."""
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(cap_s, left - 120.0))
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in time; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _replica_of(idp, pool_id, region):
    found = [r for r in idp.list_user_pool_replicas(UserPoolId=pool_id)["UserPoolReplicas"]
             if r["RegionName"] == region]
    return found[0]["Status"] if found else None


def _pool_missing(client, pool_id):
    try:
        client.describe_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _key_policy(account):
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdministers", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{account}:root"}, "Action": "kms:*", "Resource": "*"},
            {"Sid": "CognitoUsesKey", "Effect": "Allow",
             "Principal": {"Service": ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]},
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKeyWithoutPlaintext",
                        "kms:DescribeKey"],
             "Resource": "*", "Condition": {"StringEquals": {"aws:SourceAccount": account}}},
        ],
    })


def _schedule_deletion(kms, key_id):
    def retire() -> None:
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code == "KMSInvalidStateException" and \
                    kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion":
                return
            raise
    return retire


def _delete_pool(ctx, idp, pool_id):
    """Delete the pool once its replica is gone, then confirm the pool no longer describes."""
    def delete() -> None:
        for attempt in range(8):
            try:
                idp.delete_user_pool(UserPoolId=pool_id)
                break
            except ClientError as exc:
                err = exc.response["Error"]
                if err["Code"] == "ResourceNotFoundException":
                    return
                if err["Code"] != "InvalidParameterException" or _HAS_REPLICA not in err.get("Message", ""):
                    raise
                if attempt == 7:
                    raise
                time.sleep(min(2.0 * 2 ** attempt, 60.0))
        _until(ctx, lambda: _pool_missing(idp, pool_id), bool, "user pool deleted", 300)
    return delete


def _delete_replica(ctx, idp, away, pool_id, region):
    """Delete the INACTIVE replica and wait until the second Region no longer knows the pool."""
    def delete() -> None:
        status = _until(ctx, lambda: _replica_of(idp, pool_id, region),
                        lambda s: s != "CREATING", "replica out of CREATING", 900)
        if status in ("ACTIVE", "INACTIVE"):
            if status == "ACTIVE":
                idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=region, Status="INACTIVE")
                _until(ctx, lambda: _replica_of(idp, pool_id, region),
                       lambda s: s == "INACTIVE", "replica INACTIVE", 300)
            try:
                idp.delete_user_pool_replica(UserPoolId=pool_id, RegionName=region)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        _until(ctx, lambda: _replica_of(idp, pool_id, region), lambda s: s is None, "replica unlisted", 1200)
        _until(ctx, lambda: _pool_missing(away, pool_id), bool, "replica Region releases the pool", 600)
    return delete


# The replica lives in a second Region; us-east-1 unless the home Region is us-east-1.
def _away_region(home):
    return "us-east-1" if home != "us-east-1" else "us-west-2"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A secondary replica Region refuses DeleteUser with OperationNotEnabledException, and the user
    still reads back there and at home; the same access token then deletes the user at home.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-multi-region.html
    """
    idp = ctx.client("cognito-idp")
    region = _away_region(ctx.region)
    away = ctx.client("cognito-idp", region=region)
    kms = ctx.client("kms")
    away_kms = ctx.client("kms", region=region)

    policy = _key_policy(ctx.account)
    key = kms.create_key(MultiRegion=True, Policy=policy, Description=ctx.unique_name("sim2real-behav-du-key-"),
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    ctx.on_cleanup(_schedule_deletion(kms, key["KeyId"]))
    kms.replicate_key(KeyId=key["KeyId"], ReplicaRegion=region, Policy=policy,
                      Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])
    ctx.on_cleanup(_schedule_deletion(away_kms, key["KeyId"]))
    _until(ctx, lambda: away_kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]["KeyState"],
           lambda s: s == "Enabled", "replica key enabled", 180)

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-du-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key["Arn"]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_delete_pool(ctx, idp, pool_id))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="self-service-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_missing_ok(lambda c=client_id: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=c),
                               "ResourceNotFoundException"))

    member = ctx.unique_name("sim2real-member-")
    idp.admin_create_user(UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS")
    ctx.on_cleanup(_missing_ok(lambda u=member: idp.admin_delete_user(UserPoolId=pool_id, Username=u),
                               "UserNotFoundException", "ResourceNotFoundException"))
    password = f"Mr{secrets.token_hex(10)}!3z"
    idp.admin_set_user_password(UserPoolId=pool_id, Username=member, Password=password, Permanent=True)
    access = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": member, "PASSWORD": password},
    )["AuthenticationResult"]["AccessToken"]

    idp.create_user_pool_replica(UserPoolId=pool_id, RegionName=region, UserPoolTags={"sim2real": CHECK})
    ctx.on_cleanup(_delete_replica(ctx, idp, away, pool_id, region))
    settled = _until(ctx, lambda: _replica_of(idp, pool_id, region),
                     lambda s: s not in (None, "CREATING"), "replica created", 900)
    assert settled == "INACTIVE", f"a new replica settles INACTIVE; got {settled!r}"

    # Replication is eventually consistent, and a replica that has just settled can still answer
    # not-found or not-enabled for reads it allows: wait until it reads the user back.
    warming = ("ResourceNotFoundException", "UserNotFoundException", "OperationNotEnabledException")

    def replica_reads_user():
        try:
            return away.admin_get_user(UserPoolId=pool_id, Username=member)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in warming:
                return None
            raise

    _until(ctx, replica_reads_user, bool, "replica Region reading the user", 900)

    got = _refused(lambda: away.delete_user(AccessToken=access))
    assert got == ("OperationNotEnabledException", _NOT_IN_REGION), (
        f"DeleteUser in the secondary replica Region answered {got!r}"
    )
    there = _until(ctx, replica_reads_user, bool, "replica Region reading the user after the refusal", 300)
    assert there["Username"] == member and there["UserStatus"] == "CONFIRMED", (
        f"after the refused delete the replica reads status {there.get('UserStatus')!r}"
    )
    home = idp.admin_get_user(UserPoolId=pool_id, Username=member)
    assert home["Enabled"] is True, f"after the refused delete the user reads Enabled={home['Enabled']!r}"

    idp.delete_user(AccessToken=access)
    gone = _refused(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=member))
    assert gone == ("UserNotFoundException", _NO_USER), (
        f"AdminGetUser after the home Region's DeleteUser answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
