"""set-user-settings-in-replica-region-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-user-settings-in-replica-region-rejected"
GROUP = "multi-region"
SERVICES = ["cognito-idp"]

_PASSWORD = "Kx4$wNb8@hTq2sYc"
_PHONE = "+12065550142"
_SMS_MFA = [{"DeliveryMedium": "SMS", "AttributeName": "phone_number"}]
_REFUSED_HERE = "This operation is not enabled in this region for this User Pool"
_PROVISION_WAIT_S = 1200.0
_SYNC_WAIT_S = 240.0
_REPLICA_TEARDOWN_WAIT_S = 1500.0
_POOL_TEARDOWN_WAIT_S = 300.0


def _poll(probe, what: str, wait_s: float):
    """First truthy ``probe()`` answer; reads first, backs off from 1 s, raises after ``wait_s``."""
    stop = time.monotonic() + wait_s
    pause = 1.0
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"waited {wait_s:.0f}s and never saw {what}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; raises AssertionError when it succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _replicated_key(ctx, kms, away: str) -> str:
    """A multi-Region symmetric key Cognito may use, with a replica in ``away``."""
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdmin", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "CognitoUse", "Effect": "Allow",
             "Principal": {"Service": ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]},
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                        "kms:GenerateDataKeyWithoutPlaintext", "kms:DescribeKey"],
             "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}},
        ],
    })
    meta = kms.create_key(
        MultiRegion=True, Policy=policy,
        Description=ctx.unique_name("sim2real-behav-usr-key-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_schedule_deletion(kms, meta["KeyId"]))
    assert re.fullmatch(rf"arn:aws:kms:{re.escape(ctx.region)}:{ctx.account}:key/mrk-[0-9a-f]{{32}}", meta["Arn"]), (
        "CreateKey with MultiRegion answered a key ARN not shaped arn:aws:kms:<region>:<account>:key/mrk-<hex>"
    )
    kms_away = ctx.client("kms", region=away)
    kms.replicate_key(KeyId=meta["KeyId"], ReplicaRegion=away, Policy=policy,
                      Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])
    ctx.on_cleanup(_schedule_deletion(kms_away, meta["KeyId"]))
    _poll(lambda: _key_state(kms_away, meta["KeyId"]) == "Enabled", f"the key replica enabled in {away}", 120.0)
    return meta["Arn"]


def _key_state(kms, key_id: str):
    try:
        return kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return None
        raise


def _schedule_deletion(kms, key_id: str):
    def undo() -> None:
        state = _key_state(kms, key_id)
        if state in (None, "PendingDeletion", "PendingReplicaDeletion"):
            return
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)

    return undo


def _replica_status(idp, pool_id: str, region: str):
    rows = idp.list_user_pool_replicas(UserPoolId=pool_id)["UserPoolReplicas"]
    return next((r["Status"] for r in rows if r["RegionName"] == region), None)


def _remove_replica(idp, pool_id: str, region: str):
    """Deactivate and delete the replica, then wait until the pool no longer lists it."""

    def undo() -> None:
        stop = time.monotonic() + _REPLICA_TEARDOWN_WAIT_S
        pause = 1.0
        while True:
            status = _replica_status(idp, pool_id, region)
            if status is None:
                return
            if status == "ACTIVE":
                idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=region, Status="INACTIVE")
            elif status == "INACTIVE":
                try:
                    idp.delete_user_pool_replica(UserPoolId=pool_id, RegionName=region)
                except ClientError as exc:
                    # Refused while the replica is still settling into INACTIVE.
                    if exc.response["Error"]["Code"] != "InvalidParameterException":
                        raise
            if time.monotonic() > stop:
                raise AssertionError(f"the replica in {region} still reads {status!r} at teardown")
            time.sleep(pause)
            pause = min(pause * 2, 15.0)

    return undo


def _remove_pool(idp, pool_id: str):
    """Delete the pool, retrying while a removed replica is still detaching, and wait until gone."""

    def undo() -> None:
        stop = time.monotonic() + _POOL_TEARDOWN_WAIT_S
        pause = 1.0
        while True:
            try:
                idp.delete_user_pool(UserPoolId=pool_id)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    break
                if code != "InvalidParameterException" or time.monotonic() > stop:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 15.0)
        _poll(lambda: _pool_absent(idp, pool_id), "the user pool deleted", _POOL_TEARDOWN_WAIT_S)

    return undo


def _pool_absent(idp, pool_id: str) -> bool:
    try:
        idp.describe_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _profile(idp, token: str):
    """GetUser's answer once the Region serves the token, else None while activation is reaching it."""
    try:
        return idp.get_user(AccessToken=token)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("OperationNotEnabledException", "UserNotFoundException"):
            return None
        raise


def _mfa_options(idp, pool_id: str, user: str):
    return idp.admin_get_user(UserPoolId=pool_id, Username=user).get("MFAOptions", [])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """An ACTIVE replica Region refuses SetUserSettings with OperationNotEnabledException and stores no
    MFA option; the identical call in the primary Region stores it and the replica then reads it.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-multi-region.html
    """
    away = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    idp = ctx.client("cognito-idp")
    idp_away = ctx.client("cognito-idp", region=away)
    key_arn = _replicated_key(ctx, ctx.client("kms"), away)

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-usr-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_remove_pool(idp, pool_id))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[A-Za-z0-9]+", pool_id), (
        f"CreateUserPool answered a pool id not shaped <region>_<id>: {pool_id!r}"
    )
    # Legacy MFA options are writable only while pool MFA is not OFF.
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id, MfaConfiguration="OPTIONAL", SoftwareTokenMfaConfiguration={"Enabled": True}
    )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="settings-writer",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[a-z0-9]{1,128}", client_id), f"CreateUserPoolClient answered client id {client_id!r}"
    user = ctx.unique_name("sim2real-usr-user-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "phone_number", "Value": _PHONE},
                        {"Name": "phone_number_verified", "Value": "true"}],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_PASSWORD, Permanent=True)
    token = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]["AccessToken"]
    assert isinstance(token, str) and token, "AdminInitiateAuth answered no access token"
    before = _mfa_options(idp, pool_id, user)
    assert before == [], f"a new user starts with MFAOptions {before!r}"

    idp.create_user_pool_replica(UserPoolId=pool_id, RegionName=away)
    ctx.on_cleanup(_remove_replica(idp, pool_id, away))
    settled = _poll(lambda: (s if (s := _replica_status(idp, pool_id, away)) not in (None, "CREATING") else None),
                    f"the replica in {away} provisioned", _PROVISION_WAIT_S)
    if settled == "INACTIVE":
        idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=away, Status="ACTIVE")
    _poll(lambda: _replica_status(idp, pool_id, away) == "ACTIVE", f"the replica in {away} ACTIVE", _SYNC_WAIT_S)

    # The ACTIVE replica serves the primary's token for a read, so the refusal below is about the write.
    profile = _poll(lambda: _profile(idp_away, token), f"GetUser served in {away}", _SYNC_WAIT_S)
    assert profile["Username"] == user, "GetUser in the replica Region named another user"

    refused = _refusal(lambda: idp_away.set_user_settings(AccessToken=token, MFAOptions=_SMS_MFA))
    assert refused == ("OperationNotEnabledException", _REFUSED_HERE), (
        f"SetUserSettings in the ACTIVE replica Region answered {refused!r}"
    )
    unchanged = _mfa_options(idp, pool_id, user)
    assert unchanged == [], f"the refused SetUserSettings left MFAOptions {unchanged!r} in the primary"

    # The identical call in the primary Region is accepted and replicates to the replica's read.
    idp.set_user_settings(AccessToken=token, MFAOptions=_SMS_MFA)
    stored = _mfa_options(idp, pool_id, user)
    assert stored == _SMS_MFA, f"SetUserSettings in the primary stored MFAOptions {stored!r}"
    mirrored = _poll(lambda: _mfa_options(idp_away, pool_id, user) or None,
                     f"the stored MFA option read in {away}", _SYNC_WAIT_S)
    assert mirrored == _SMS_MFA, f"AdminGetUser in the replica Region reads MFAOptions {mirrored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
