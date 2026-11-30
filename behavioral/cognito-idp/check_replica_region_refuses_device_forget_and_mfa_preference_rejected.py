"""replica-region-refuses-device-forget-and-mfa-preference-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replica-region-refuses-device-forget-and-mfa-preference-rejected"
GROUP = "multi-region"
SERVICES = ["cognito-idp"]

_REFUSED = "This operation is not enabled in this region for this User Pool"
_POOL_HAS_REPLICA = (
    "Cannot delete user pool that has secondary replicas. "
    "Please delete all replicas before deleting the user pool."
)
_MFA_OFF = {"Enabled": False, "PreferredMfa": False}


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded with {got!r}")


def _wait(read, done, what, budget_s):
    """Call ``read`` until ``done(value)``; back off from 2 s, raise with the last value at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _replica_status(idp, pool_id, region):
    for replica in idp.list_user_pool_replicas(UserPoolId=pool_id)["UserPoolReplicas"]:
        if replica["RegionName"] == region:
            return replica["Status"]
    return None


def _pool_gone(idp, pool_id):
    try:
        idp.describe_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_replica(idp, remote, pool_id, region):
    """Delete the replica once it has left CREATING, then wait until neither Region knows it."""
    status = _wait(
        lambda: _replica_status(idp, pool_id, region),
        lambda s: s != "CREATING",
        "replica leaving CREATING",
        600,
    )
    if status == "ACTIVE":
        idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=region, Status="INACTIVE")
        _wait(lambda: _replica_status(idp, pool_id, region), lambda s: s != "ACTIVE", "replica INACTIVE", 300)
    if _replica_status(idp, pool_id, region) == "INACTIVE":
        try:
            idp.delete_user_pool_replica(UserPoolId=pool_id, RegionName=region)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _wait(lambda: _replica_status(idp, pool_id, region), lambda s: s is None, "replica unlisted", 1200)
    _wait(lambda: _pool_gone(remote, pool_id), bool, "replica Region forgetting the pool", 300)


def _drop_pool(idp, pool_id):
    """Delete the pool, waiting out a replica that is still being removed, then confirm it is gone."""
    deadline = time.monotonic() + 600
    pause = 2.0
    for _ in range(10):
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "ResourceNotFoundException":
                return
            if (err["Code"], err.get("Message")) != ("InvalidParameterException", _POOL_HAS_REPLICA):
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)
    _wait(lambda: _pool_gone(idp, pool_id), bool, "pool deletion", 300)


def _drop_user(idp, pool_id, username):
    try:
        idp.admin_delete_user(UserPoolId=pool_id, Username=username)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("UserNotFoundException", "ResourceNotFoundException"):
            raise


def _retire_key(kms, key_id):
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _key_policy(account):
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "OwnerAdministers",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "UserPoolEncryption",
                "Effect": "Allow",
                "Principal": {"Service": ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]},
                "Action": [
                    "kms:Encrypt",
                    "kms:Decrypt",
                    "kms:ReEncrypt*",
                    "kms:GenerateDataKeyWithoutPlaintext",
                    "kms:DescribeKey",
                ],
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:SourceAccount": account}},
            },
        ],
    })


# Replication needs a second Region; us-east-1 unless home is us-east-1.
def _second_region(home):
    return "us-east-1" if home != "us-east-1" else "us-west-2"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A secondary replica Region refuses AdminForgetDevice and AdminSetUserMFAPreference with
    OperationNotEnabledException, while it still serves AdminGetUser and AdminListDevices for the
    replicated user and the primary Region accepts the identical MFA preference call.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-multi-region.html
    """
    idp = ctx.client("cognito-idp")
    other = _second_region(ctx.region)
    remote = ctx.client("cognito-idp", region=other)
    kms = ctx.client("kms")
    kms_other = ctx.client("kms", region=other)

    policy = _key_policy(ctx.account)
    key = kms.create_key(
        MultiRegion=True,
        Description=ctx.unique_name("sim2real-behav-cip-mrk-"),
        Policy=policy,
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id = key["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _retire_key(kms, k))
    kms.replicate_key(KeyId=key_id, ReplicaRegion=other, Policy=policy,
                      Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])
    ctx.on_cleanup(lambda k=key_id: _retire_key(kms_other, k))
    _wait(lambda: kms_other.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"],
          lambda s: s == "Enabled", "replica key Enabled", 120)

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cip-mrr-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        DeviceConfiguration={"ChallengeRequiredOnNewDevice": False, "DeviceOnlyRememberedOnUserPrompt": True},
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key["Arn"]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda p=pool_id: _drop_pool(idp, p))

    username = ctx.unique_name("sim2real-u-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(lambda p=pool_id, u=username: _drop_user(idp, p, u))
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=f"Pw1!{uuid.uuid4().hex}", Permanent=True
    )

    idp.create_user_pool_replica(UserPoolId=pool_id, RegionName=other)
    ctx.on_cleanup(lambda p=pool_id: _drop_replica(idp, remote, p, other))
    status = _wait(lambda: _replica_status(idp, pool_id, other),
                   lambda s: s not in (None, "CREATING"), "replica creation", 900)
    assert status == "INACTIVE", f"a new replica settles INACTIVE; got {status!r}"

    # A just-settled replica can still answer not-found or not-enabled until its Region serves the
    # pool; wait until it lists the replicated user's devices, a call INACTIVE replicas allow.
    warming = ("ResourceNotFoundException", "UserNotFoundException", "OperationNotEnabledException")

    def served_devices():
        try:
            return remote.admin_list_devices(UserPoolId=pool_id, Username=username)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in warming:
                return None
            raise

    first = _wait(served_devices, bool, "the replica Region serving the replicated user", 600)
    assert first["Devices"] == [], f"the replica lists no devices for a new user; got {first['Devices']!r}"
    seen = remote.admin_get_user(UserPoolId=pool_id, Username=username)
    assert seen["Username"] == username, f"replica AdminGetUser names {seen['Username']!r}"

    device_key = f"{ctx.region}_{uuid.uuid4()}"
    forget = _refusal(lambda: remote.admin_forget_device(
        UserPoolId=pool_id, Username=username, DeviceKey=device_key))
    prefer = _refusal(lambda: remote.admin_set_user_mfa_preference(
        UserPoolId=pool_id, Username=username, SMSMfaSettings=_MFA_OFF))
    home_forget = _refusal(lambda: idp.admin_forget_device(
        UserPoolId=pool_id, Username=username, DeviceKey=device_key))
    idp.admin_set_user_mfa_preference(UserPoolId=pool_id, Username=username, SMSMfaSettings=_MFA_OFF)
    replica_answers = f"replica answers: forget {forget!r}, MFA preference {prefer!r}, primary forget {home_forget!r}"

    listed = remote.admin_list_devices(UserPoolId=pool_id, Username=username)
    assert listed["Devices"] == [], f"the replica lists no devices for a new user; got {listed['Devices']!r}"
    assert forget == ("OperationNotEnabledException", _REFUSED), (
        f"replica AdminForgetDevice: {replica_answers}"
    )
    assert prefer == ("OperationNotEnabledException", _REFUSED), (
        f"replica AdminSetUserMFAPreference answered {prefer!r}"
    )
    assert home_forget == ("ResourceNotFoundException", "Device does not exist."), (
        f"primary AdminForgetDevice of an unknown device answered {home_forget!r}"
    )
    after = remote.admin_get_user(UserPoolId=pool_id, Username=username)
    assert after.get("PreferredMfaSetting") is None, (
        f"the refused calls left a preferred MFA setting on the replica: {after.get('PreferredMfaSetting')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
