"""global-sign-out-in-inactive-replica-region-rejected-until-activated."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "global-sign-out-in-inactive-replica-region-rejected-until-activated"
GROUP = "multi-region"
SERVICES = ["cognito-idp"]

_REGION_REFUSAL = "This operation is not enabled in this region for this User Pool"
_ACCESS_REVOKED = "Access Token has been revoked"
_REFRESH_REVOKED = "Refresh Token has been revoked"
_TOKEN_SHAPE = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_POOL_ID_SHAPE = r"[\w-]+_[0-9a-zA-Z]+"
_MRK_ID_SHAPE = r"mrk-[0-9a-f]{32}"


def _refused(call) -> tuple:
    """The (code, message) a refused ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _poll(read, what: str, budget_s: float):
    """First truthy ``read()``; reads at once, backs off from 1 s, raises after ``budget_s``."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"no {what} within {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _key_policy(account: str) -> str:
    """Account administration plus the Cognito principals that encrypt user pool data."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdmin", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "CognitoUse", "Effect": "Allow",
             "Principal": {"Service": ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]},
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                        "kms:GenerateDataKeyWithoutPlaintext", "kms:DescribeKey"],
             "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": account}}},
        ],
    })


def _schedule_key_deletion(kms, key_id: str):
    def retire() -> None:
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            if exc.response["Error"]["Code"] == "KMSInvalidStateException":
                state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
                if state in ("PendingDeletion", "PendingReplicaDeletion"):
                    return
            raise

    return retire


def _key_state(kms, key_id: str):
    try:
        return kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return None
        raise


def _replica_row(idp, pool_id: str, region: str):
    rows = idp.list_user_pool_replicas(UserPoolId=pool_id)["UserPoolReplicas"]
    return next((r for r in rows if r["RegionName"] == region), None)


def _remove_replica(idp, pool_id: str, region: str):
    """Deactivate and delete the replica, then wait until the primary no longer lists it."""

    def remove() -> None:
        deadline = time.monotonic() + 1500.0
        pause = 1.0
        while True:
            row = _replica_row(idp, pool_id, region)
            if row is None:
                return
            if row["Status"] == "ACTIVE":
                idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=region, Status="INACTIVE")
            elif row["Status"] == "INACTIVE":
                try:
                    idp.delete_user_pool_replica(UserPoolId=pool_id, RegionName=region)
                except ClientError as exc:
                    # Refused while a status change is still settling; the loop reads again.
                    if exc.response["Error"]["Code"] != "InvalidParameterException":
                        raise
            if time.monotonic() > deadline:
                raise AssertionError(f"the {region} replica was still {row['Status']!r} at the deadline")
            time.sleep(pause)
            pause = min(pause * 2, 15.0)

    return remove


def _remove_pool(idp, pool_id: str):
    """Delete the pool, retrying while a removed replica is still detaching, then wait for it to go."""

    def remove() -> None:
        deadline = time.monotonic() + 300.0
        pause = 1.0
        while True:
            try:
                idp.delete_user_pool(UserPoolId=pool_id)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    break
                if code != "InvalidParameterException" or time.monotonic() > deadline:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 15.0)
        _poll(lambda: _pool_absent(idp, pool_id), "user pool deletion", 300.0)

    return remove


def _pool_absent(idp, pool_id: str) -> bool:
    try:
        idp.describe_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _replicated_user(remote, pool_id: str, username: str):
    """AdminGetUser in the replica Region once it serves the replicated user, else None."""
    try:
        return remote.admin_get_user(UserPoolId=pool_id, Username=username)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in (
            "ResourceNotFoundException", "UserNotFoundException", "OperationNotEnabledException",
        ):
            return None
        raise


def _profile_once_active(remote, token: str):
    """GetUser in the replica Region once activation reaches it, else None."""
    try:
        return remote.get_user(AccessToken=token)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "OperationNotEnabledException":
            return None
        raise


def _refresh(idp, pool_id: str, client_id: str, refresh_token: str) -> dict:
    return idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": refresh_token},
    )["AuthenticationResult"]


def _sign_out_visible(remote, token: str) -> bool:
    """Whether GetUser in ``remote`` now refuses ``token`` as not authorized."""
    try:
        remote.get_user(AccessToken=token)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotAuthorizedException":
            return True
        raise
    return False


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """An INACTIVE replica Region refuses GlobalSignOut with OperationNotEnabledException and leaves the
    token working; once the replica is ACTIVE the same call there succeeds and revokes the tokens.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-multi-region.html
    """
    # The replica lives in a second swept Region: us-east-1, or us-west-2 when the run is there.
    away = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    idp = ctx.client("cognito-idp")
    remote = ctx.client("cognito-idp", region=away)
    kms = ctx.client("kms")
    kms_away = ctx.client("kms", region=away)

    policy = _key_policy(ctx.account)
    key = kms.create_key(
        MultiRegion=True, Policy=policy,
        Description=ctx.unique_name("sim2real-behav-gso-key-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_schedule_key_deletion(kms, key["KeyId"]))
    assert re.fullmatch(_MRK_ID_SHAPE, key["KeyId"]), "the multi-Region key id is not mrk- and 32 hex digits"
    assert re.fullmatch(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key['KeyId'])}", key["Arn"]
    ), "the key ARN does not name this Region, this account and the created key id"
    kms.replicate_key(KeyId=key["KeyId"], ReplicaRegion=away, Policy=policy,
                      Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])
    ctx.on_cleanup(_schedule_key_deletion(kms_away, key["KeyId"]))
    _poll(lambda: _key_state(kms_away, key["KeyId"]) == "Enabled", "enabled key replica", 120.0)

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-gso-pool-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key["Arn"]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_remove_pool(idp, pool_id))
    assert re.fullmatch(_POOL_ID_SHAPE, pool_id) and pool_id.startswith(f"{ctx.region}_"), (
        f"user pool id {pool_id!r} does not have the <region>_<suffix> form"
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-gso-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), f"app client id of length {len(client_id)} is off its pattern"

    username = ctx.unique_name("sim2real-gso-user-")
    password = f"Gs0!{uuid.uuid4().hex}"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)
    session = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    access, refresh = session["AccessToken"], session["RefreshToken"]
    assert _TOKEN_SHAPE.fullmatch(access), "the access token is not three base64url segments"
    assert isinstance(refresh, str) and refresh, f"sign-in returned refresh token {refresh!r}"

    idp.create_user_pool_replica(UserPoolId=pool_id, RegionName=away)
    ctx.on_cleanup(_remove_replica(idp, pool_id, away))
    settled = _poll(
        lambda: (lambda r: r if r and r["Status"] != "CREATING" else None)(
            _replica_row(idp, pool_id, away)),
        "replica past CREATING", 1200.0,
    )
    assert (settled["Status"], settled["Role"]) == ("INACTIVE", "SECONDARY"), (
        f"a new replica settled as {settled['Status']!r}/{settled['Role']!r}, expected INACTIVE/SECONDARY"
    )
    seen = _poll(lambda: _replicated_user(remote, pool_id, username), "replicated user", 600.0)
    assert seen["Username"] == username, f"the replica serves user {seen['Username']!r}"

    refusal = _refused(lambda: remote.global_sign_out(AccessToken=access))
    assert refusal == ("OperationNotEnabledException", _REGION_REFUSAL), (
        f"GlobalSignOut in the INACTIVE replica Region answered {refusal!r}"
    )
    profile = idp.get_user(AccessToken=access)
    assert profile["Username"] == username, f"after the refusal GetUser named {profile['Username']!r}"
    renewed = _refresh(idp, pool_id, client_id, refresh)
    assert _TOKEN_SHAPE.fullmatch(renewed["AccessToken"]), "the refresh after the refusal issued no JWT"

    idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=away, Status="ACTIVE")
    _poll(lambda: (_replica_row(idp, pool_id, away) or {}).get("Status") == "ACTIVE",
          "replica ACTIVE", 600.0)
    served = _poll(lambda: _profile_once_active(remote, access), "GetUser in the active replica", 600.0)
    assert served["Username"] == username, f"the active replica's GetUser named {served['Username']!r}"

    remote.global_sign_out(AccessToken=access)
    _poll(lambda: _sign_out_visible(remote, access), "access token revocation", 120.0)
    revoked = _refused(lambda: remote.get_user(AccessToken=access))
    assert revoked == ("NotAuthorizedException", _ACCESS_REVOKED), (
        f"GetUser after GlobalSignOut in the active replica answered {revoked!r}"
    )
    stale = _refused(lambda: _refresh(remote, pool_id, client_id, refresh))
    assert stale == ("NotAuthorizedException", _REFRESH_REVOKED), (
        f"refreshing a signed-out session in the active replica answered {stale!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
