"""replica-region-refuses-password-and-device-writes-the-primary-accepts."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replica-region-refuses-password-and-device-writes-the-primary-accepts"
GROUP = "multi-region"
SERVICES = ["cognito-idp"]

_FIRST_PASSWORD = "Wq5!nTr8#kLm3vZ"
_SECOND_PASSWORD = "Hy2@pXc7$dGs9bN"
_NOT_IN_REPLICA = "This operation is not enabled in this region for this User Pool"
_BAD_CREDENTIALS = "Incorrect username or password."
_REMEMBERED_ATTR = "dev:device_remembered_status"
_REPLICA_SYNC_WAIT_S = 180.0
_REPLICA_PROVISION_WAIT_S = 1200.0
_REPLICA_TEARDOWN_WAIT_S = 1500.0
_POOL_TEARDOWN_WAIT_S = 300.0
_JWT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until(probe, what: str, wait_s: float):
    """Return the first truthy ``probe()`` result, backing off from 1 s; raise once ``wait_s`` has passed."""
    stop = time.monotonic() + wait_s
    pause = 1.0
    while True:
        seen = probe()
        if seen:
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"gave up after {wait_s:.0f}s waiting for {what}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _multi_region_key(ctx, kms_home, other_region: str) -> str:
    """A multi-Region symmetric key usable by Cognito here and replicated to ``other_region``."""
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "OwnerAdministers", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "UserPoolsEncrypt", "Effect": "Allow",
             # User pool encryption also runs through the identity store service principal.
             "Principal": {"Service": ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]},
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                        "kms:GenerateDataKeyWithoutPlaintext", "kms:DescribeKey"],
             "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}},
        ],
    })
    meta = kms_home.create_key(
        MultiRegion=True,
        Policy=policy,
        Description=ctx.unique_name("sim2real-behav-cip-mrk-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id = meta["KeyId"]
    ctx.on_cleanup(_retire_key(kms_home, key_id))

    kms_away = ctx.client("kms", region=other_region)
    kms_home.replicate_key(KeyId=key_id, ReplicaRegion=other_region, Policy=policy)
    ctx.on_cleanup(_retire_key(kms_away, key_id))
    _until(lambda: _key_enabled(kms_away, key_id), f"the key replica in {other_region}", 60.0)
    return meta["Arn"]


def _key_enabled(kms, key_id: str) -> bool:
    try:
        return kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "Enabled"
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return False
        raise


def _retire_key(kms, key_id: str):
    def retire() -> None:
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state in ("PendingDeletion", "PendingReplicaDeletion"):
            return
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)

    return retire


def _replica_status(idp, pool_id: str, region: str):
    rows = idp.list_user_pool_replicas(UserPoolId=pool_id)["UserPoolReplicas"]
    return next((r["Status"] for r in rows if r["RegionName"] == region), None)


def _settled_status(idp, pool_id: str, region: str):
    """The replica's status once it has left CREATING, else None."""
    status = _replica_status(idp, pool_id, region)
    return None if status in (None, "CREATING") else status


def _drop_replica(idp, pool_id: str, region: str):
    """Delete the replica once it has left CREATING, then wait until it is no longer listed."""

    def drop() -> None:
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
                    if exc.response["Error"]["Code"] != "InvalidParameterException":
                        raise
            if time.monotonic() > stop:
                raise AssertionError(f"replica in {region} still listed as {status!r} at teardown")
            time.sleep(pause)
            pause = min(pause * 2, 15.0)

    return drop


def _drop_pool(idp, pool_id: str):
    """Delete the pool, waiting while a deleted replica is still detaching from it."""

    def drop() -> None:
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
        _until(lambda: _pool_gone(idp, pool_id), "the user pool to be deleted", _POOL_TEARDOWN_WAIT_S)

    return drop


def _pool_gone(idp, pool_id: str) -> bool:
    try:
        idp.describe_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _sign_in(idp, pool_id: str, client_id: str, user: str, password: str) -> dict:
    return idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": password},
    )


def _bearer_session(answer: dict, what: str) -> dict:
    """The AuthenticationResult of a sign-in, asserted to carry a Bearer JWT access token."""
    session = answer["AuthenticationResult"]
    assert session["TokenType"] == "Bearer", f"{what} issued TokenType {session['TokenType']!r}"
    token = session["AccessToken"]
    assert _JWT.fullmatch(token), f"{what} issued an access token that is not three base64url segments"
    return session


def _remembered(idp, pool_id: str, user: str, device_key: str) -> str:
    attrs = idp.admin_get_device(UserPoolId=pool_id, Username=user, DeviceKey=device_key)
    pairs = {a["Name"]: a["Value"] for a in attrs["Device"]["DeviceAttributes"]}
    return pairs.get(_REMEMBERED_ATTR)


def _profile_served(idp, token: str):
    """GetUser's answer once the Region serves it, else None while it is still catching up."""
    try:
        return idp.get_user(AccessToken=token)
    except ClientError as exc:
        # Activation reaches the replica Region after ListUserPoolReplicas reports it.
        if exc.response["Error"]["Code"] == "OperationNotEnabledException":
            return None
        raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """An active replica Region serves a primary-issued access token for reads but refuses ChangePassword
    and AdminUpdateDeviceStatus with OperationNotEnabledException, changing nothing; the same calls in
    the primary Region take effect.
    """
    away = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    idp = ctx.client("cognito-idp")
    idp_away = ctx.client("cognito-idp", region=away)
    key_arn = _multi_region_key(ctx, ctx.client("kms"), away)

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cip-mrr-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_arn},
        DeviceConfiguration={"ChallengeRequiredOnNewDevice": False, "DeviceOnlyRememberedOnUserPrompt": True},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[A-Za-z0-9]+", pool_id), (
        f"CreateUserPool returned a pool id not shaped <region>_<suffix>: {len(pool_id)} chars"
    )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-behav-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[a-z0-9]{20,}", client_id), (
        f"CreateUserPoolClient returned a client id not shaped [a-z0-9]{{20,}}: {len(client_id)} chars"
    )
    user = ctx.unique_name("sim2real-behav-member-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_FIRST_PASSWORD, Permanent=True)

    signed_in = _bearer_session(_sign_in(idp, pool_id, client_id, user, _FIRST_PASSWORD), "the first sign-in")
    token = signed_in["AccessToken"]
    device_key = signed_in["NewDeviceMetadata"]["DeviceKey"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}_{_UUID}", device_key), (
        f"the first sign-in minted a device key not shaped <region>_<uuid>: {len(device_key)} chars"
    )
    attrs = idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserAttributes"]
    sub = next(a["Value"] for a in attrs if a["Name"] == "sub")
    assert re.fullmatch(_UUID, sub), f"the user's sub is not a UUID: {len(sub)} chars"
    idp.confirm_device(
        AccessToken=token, DeviceKey=device_key, DeviceName="sim2real-behav-laptop",
        DeviceSecretVerifierConfig={
            "PasswordVerifier": base64.b64encode(b"verifier-bytes-for-this-device").decode(),
            "Salt": base64.b64encode(b"salt-bytes-16-ok").decode(),
        },
    )
    before = _remembered(idp, pool_id, user, device_key)
    assert before == "not_remembered", f"a device confirmed without a prompt answer reads {before!r}"

    idp.create_user_pool_replica(UserPoolId=pool_id, RegionName=away)
    ctx.on_cleanup(_drop_replica(idp, pool_id, away))
    # A new replica provisions for minutes; once it leaves CREATING it is activated unless already active.
    settled = _until(lambda: _settled_status(idp, pool_id, away), f"the replica in {away} to provision",
                     _REPLICA_PROVISION_WAIT_S)
    if settled == "INACTIVE":
        idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=away, Status="ACTIVE")
    _until(lambda: _replica_status(idp, pool_id, away) == "ACTIVE", f"the replica in {away} to activate",
           _REPLICA_SYNC_WAIT_S)

    # The active replica honours the primary's token for a read, so the refusals below are about writes.
    replica_profile = _until(lambda: _profile_served(idp_away, token), f"GetUser to answer in {away}",
                             _REPLICA_SYNC_WAIT_S)
    assert replica_profile["Username"] == user, (
        f"GetUser in the replica Region named {replica_profile['Username']!r}, not the signed-in user"
    )
    replica_sub = next((a["Value"] for a in replica_profile["UserAttributes"] if a["Name"] == "sub"), None)
    assert replica_sub == sub, "GetUser in the replica Region did not carry the user's sub from the primary"

    refused_password = _refusal(lambda: idp_away.change_password(
        AccessToken=token, PreviousPassword=_FIRST_PASSWORD, ProposedPassword=_SECOND_PASSWORD))
    assert refused_password == ("OperationNotEnabledException", _NOT_IN_REPLICA), (
        f"ChangePassword in the replica Region answered {refused_password!r}"
    )
    refused_device = _refusal(lambda: idp_away.admin_update_device_status(
        UserPoolId=pool_id, Username=user, DeviceKey=device_key, DeviceRememberedStatus="remembered"))
    assert refused_device == ("OperationNotEnabledException", _NOT_IN_REPLICA), (
        f"AdminUpdateDeviceStatus in the replica Region answered {refused_device!r}"
    )

    # Nothing changed: the first password still signs in, the second does not, the device is unchanged.
    _bearer_session(_sign_in(idp, pool_id, client_id, user, _FIRST_PASSWORD), "the unchanged password")
    wrong = _refusal(lambda: _sign_in(idp, pool_id, client_id, user, _SECOND_PASSWORD))
    assert wrong == ("NotAuthorizedException", _BAD_CREDENTIALS), (
        f"signing in with the refused new password answered {wrong!r}"
    )
    unchanged = _remembered(idp, pool_id, user, device_key)
    assert unchanged == "not_remembered", f"a refused status update left the device {unchanged!r}"

    # The identical calls in the primary Region take effect.
    idp.change_password(AccessToken=token, PreviousPassword=_FIRST_PASSWORD, ProposedPassword=_SECOND_PASSWORD)
    _bearer_session(_sign_in(idp, pool_id, client_id, user, _SECOND_PASSWORD), "the changed password")
    stale = _refusal(lambda: _sign_in(idp, pool_id, client_id, user, _FIRST_PASSWORD))
    assert stale == ("NotAuthorizedException", _BAD_CREDENTIALS), (
        f"signing in with the replaced password answered {stale!r}"
    )
    idp.admin_update_device_status(
        UserPoolId=pool_id, Username=user, DeviceKey=device_key, DeviceRememberedStatus="remembered")
    after = _remembered(idp, pool_id, user, device_key)
    assert after == "remembered", f"AdminUpdateDeviceStatus in the primary Region left the device {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
