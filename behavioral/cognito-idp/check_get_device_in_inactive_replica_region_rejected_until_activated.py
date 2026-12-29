"""get-device-in-inactive-replica-region-rejected-until-activated."""
from __future__ import annotations

import base64
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-device-in-inactive-replica-region-rejected-until-activated"
GROUP = "multi-region-replication"
SERVICES = ["cognito-idp"]

_UNAVAILABLE = "This operation is not enabled in this region for this User Pool"
_HAS_REPLICA = (
    "Cannot delete user pool that has secondary replicas. "
    "Please delete all replicas before deleting the user pool."
)
# Replica provisioning and removal take minutes; every wait is also capped by the run's time left.
_PROVISION_CAP_S = 1200.0
_REMOVAL_CAP_S = 900.0


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an accepted call raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused; it answered keys {sorted(answer)!r}")


def _until(ctx, probe, what, cap_s: float):
    """First truthy ``probe()``; reads at once, backs off from 1 s, raises when the cap or run ends."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(30.0, min(cap_s, left - 90.0))
    deadline = time.monotonic() + budget
    pause = 1.0
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            label = what() if callable(what) else what
            raise AssertionError(f"{label}: not reached within {budget:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _replica_status(idp, pool_id: str, region: str):
    """The replica's status in ``region`` as the primary lists it, or None when unlisted."""
    rows = idp.list_user_pool_replicas(UserPoolId=pool_id)["UserPoolReplicas"]
    return next((r["Status"] for r in rows if r["RegionName"] == region), None)


def _out_of_creating(idp, pool_id: str, region: str):
    """[status] once the replica is past CREATING ([None] when unlisted), else None."""
    status = _replica_status(idp, pool_id, region)
    return None if status == "CREATING" else [status]


def _provisioned(idp, pool_id: str, region: str):
    """The replica's status once it is listed and past CREATING, else None."""
    status = _replica_status(idp, pool_id, region)
    return None if status in (None, "CREATING") else status


def _pool_absent(idp, pool_id: str) -> bool:
    try:
        idp.describe_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _cmk_policy(account: str) -> str:
    """Owner administration plus the Cognito principals the data-protection guide names."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdmin", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "CognitoUse", "Effect": "Allow",
             "Principal": {"Service": ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]},
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                        "kms:GenerateDataKeyWithoutPlaintext", "kms:DescribeKey"],
             "Resource": "*", "Condition": {"StringEquals": {"aws:SourceAccount": account}}},
        ],
    })


def _retire_key(kms, key_id: str):
    """Schedule one Region's copy of the key for deletion; a copy already pending is left alone."""

    def retire() -> None:
        try:
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)

    return retire


def _remove_replica(ctx, idp, remote, pool_id: str, region: str):
    """Let the replica settle, deactivate it if active, delete it, and wait until both Regions forget it."""

    def remove() -> None:
        status = _until(ctx, lambda: _out_of_creating(idp, pool_id, region), "replica leaving CREATING",
                        _PROVISION_CAP_S)[0]
        if status == "ACTIVE":
            idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=region, Status="INACTIVE")
            _until(ctx, lambda: _replica_status(idp, pool_id, region) == "INACTIVE",
                   "replica deactivation", _REMOVAL_CAP_S)
        if status in ("ACTIVE", "INACTIVE"):
            try:
                idp.delete_user_pool_replica(UserPoolId=pool_id, RegionName=region)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        _until(ctx, lambda: _replica_status(idp, pool_id, region) is None, "replica unlisted", _REMOVAL_CAP_S)
        _until(ctx, lambda: _pool_absent(remote, pool_id), "replica Region dropping the pool", _REMOVAL_CAP_S)

    return remove


def _remove_pool(ctx, idp, pool_id: str):
    """Delete the pool, backing off while a removed replica is still detaching, then confirm it is gone."""

    def remove() -> None:
        pause = 2.0
        for attempt in range(10):
            try:
                idp.delete_user_pool(UserPoolId=pool_id)
                break
            except ClientError as exc:
                err = exc.response["Error"]
                if err["Code"] == "ResourceNotFoundException":
                    return
                if (err["Code"], err.get("Message")) != ("InvalidParameterException", _HAS_REPLICA) or attempt == 9:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 60.0)
        _until(ctx, lambda: _pool_absent(idp, pool_id), "pool deletion", _REMOVAL_CAP_S)

    return remove


def _drop_user(idp, pool_id: str, username: str):
    def drop() -> None:
        try:
            idp.admin_delete_user(UserPoolId=pool_id, Username=username)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("UserNotFoundException", "ResourceNotFoundException"):
                raise

    return drop



def _signed_in(answer) -> dict:
    """The AuthenticationResult of a sign-in, asserted to carry a Bearer JWT access token."""
    result = answer["AuthenticationResult"]
    assert result["TokenType"] == "Bearer", f"a sign-in returned token type {result['TokenType']!r}"
    assert re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", result["AccessToken"]), (
        f"the access token is not a three-segment JWT: {len(result['AccessToken'])} chars"
    )
    return result


def _replicated_key(ctx, kms, kms_other, other: str) -> str:
    """A multi-Region key Cognito may use, replicated to ``other``; both copies retire in cleanup."""
    label = [{"TagKey": "sim2real", "TagValue": CHECK}]
    policy = _cmk_policy(ctx.account)
    key = kms.create_key(MultiRegion=True, Policy=policy, Tags=label,
                         Description=ctx.unique_name("sim2real-behav-mrr-tok-"))["KeyMetadata"]
    ctx.on_cleanup(_retire_key(kms, key["KeyId"]))
    assert re.fullmatch(rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/mrk-[0-9a-f]{{32}}",
                        key["Arn"]), f"a multi-Region key ARN is not shaped .../key/mrk-<32 hex>: {len(key['Arn'])} chars"
    kms.replicate_key(KeyId=key["KeyId"], ReplicaRegion=other, Policy=policy, Tags=label)
    ctx.on_cleanup(_retire_key(kms_other, key["KeyId"]))
    _until(ctx, lambda: kms_other.describe_key(KeyId=key["KeyId"])["KeyMetadata"]["KeyState"] == "Enabled",
           "replica key enabled", 300.0)
    return key["Arn"]


def _device_once_active(idp, token: str, device_key: str, last: list):
    """GetDevice's answer, or None while the Region does not serve the device yet; keeps the refusal."""
    try:
        return idp.get_device(AccessToken=token, DeviceKey=device_key)
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] not in ("OperationNotEnabledException", "ResourceNotFoundException"):
            raise
        last[:] = [(err["Code"], err.get("Message", ""))]
        return None


def _listed_devices(remote, pool_id: str, username: str):
    """The device keys the replica lists for the user once it serves the user, else None."""
    try:
        devices = remote.admin_list_devices(UserPoolId=pool_id, Username=username)["Devices"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ResourceNotFoundException", "UserNotFoundException"):
            return None
        raise
    return {d["DeviceKey"] for d in devices} or None


def _device_name(device: dict):
    return next((a["Value"] for a in device["DeviceAttributes"] if a["Name"] == "device_name"), None)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """An INACTIVE secondary replica refuses GetDevice with OperationNotEnabledException while it lists
    the replicated device to an administrator; once the replica is ACTIVE the same token's GetDevice
    there answers with the device the primary returns.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-multi-region.html
    """
    # Replication needs a second Region; us-east-1 unless the run is already there.
    other = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    idp = ctx.client("cognito-idp")
    remote = ctx.client("cognito-idp", region=other)
    key_arn = _replicated_key(ctx, ctx.client("kms"), ctx.client("kms", region=other), other)

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-mrr-dev-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_arn},
        DeviceConfiguration={"ChallengeRequiredOnNewDevice": False, "DeviceOnlyRememberedOnUserPrompt": False},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_remove_pool(ctx, idp, pool_id))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"the pool id is not shaped <region>_<suffix>: {len(pool_id)} chars"
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-behav-tok-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[0-9a-z]{1,128}", client_id), f"the client id is not [0-9a-z]+: {len(client_id)} chars"

    member = ctx.unique_name("sim2real-behav-holder-")
    secret = f"Aa1!{uuid.uuid4().hex}"
    idp.admin_create_user(UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS")
    ctx.on_cleanup(_drop_user(idp, pool_id, member))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=member, Password=secret, Permanent=True)
    session = _signed_in(idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": member, "PASSWORD": secret}))
    token = session["AccessToken"]
    device_key = session["NewDeviceMetadata"]["DeviceKey"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-f-]{{36}}", device_key), (
        f"the sign-in minted a device key not shaped <region>_<uuid>: {len(device_key)} chars"
    )
    name = ctx.unique_name("sim2real-tablet-")
    idp.confirm_device(
        AccessToken=token, DeviceKey=device_key, DeviceName=name,
        DeviceSecretVerifierConfig={"PasswordVerifier": base64.b64encode(b"device-verifier-bytes").decode(),
                                    "Salt": base64.b64encode(b"sixteen-byte-slt").decode()},
    )
    # A just-confirmed device can read as unknown for a moment; poll until the primary serves it.
    last: list = []
    home = _until(ctx, lambda: _device_once_active(idp, token, device_key, last),
                  lambda: f"GetDevice answering in the primary (last refusal {last!r})", 120.0)["Device"]
    assert (home["DeviceKey"], _device_name(home)) == (device_key, name), (
        f"the primary's GetDevice answered key match {home['DeviceKey'] == device_key}, name {_device_name(home)!r}"
    )

    idp.create_user_pool_replica(UserPoolId=pool_id, RegionName=other)
    ctx.on_cleanup(_remove_replica(ctx, idp, remote, pool_id, other))
    settled = _until(ctx, lambda: _provisioned(idp, pool_id, other), "replica provisioning", _PROVISION_CAP_S)
    assert settled == "INACTIVE", f"a new replica settles INACTIVE; it reads {settled!r}"

    listed = _until(ctx, lambda: _listed_devices(remote, pool_id, member), "the replica listing the device",
                    _PROVISION_CAP_S)
    assert listed == {device_key}, f"the replica's AdminListDevices holds {len(listed)} key(s), not the one device"

    refused = _refusal(lambda: remote.get_device(AccessToken=token, DeviceKey=device_key))
    assert refused == ("OperationNotEnabledException", _UNAVAILABLE), (
        f"GetDevice in the INACTIVE replica Region answered {refused!r}"
    )

    idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=other, Status="ACTIVE")
    _until(ctx, lambda: _replica_status(idp, pool_id, other) == "ACTIVE", "replica activation", _PROVISION_CAP_S)
    served = _until(ctx, lambda: _device_once_active(remote, token, device_key, last),
                    lambda: f"GetDevice answering in the ACTIVE replica (last refusal {last!r})", 300.0)["Device"]
    assert (served["DeviceKey"], _device_name(served)) == (device_key, name), (
        f"the ACTIVE replica's GetDevice answered key match {served['DeviceKey'] == device_key}, "
        f"name {_device_name(served)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
