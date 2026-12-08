"""revoke-token-in-inactive-replica-region-rejected."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "revoke-token-in-inactive-replica-region-rejected"
GROUP = "multi-region-replication"
SERVICES = ["cognito-idp"]

_NOT_HERE = "This operation is not enabled in this region for this User Pool"
_REVOKED = "Refresh Token has been revoked"
_POOL_ID = re.compile(r"[\w-]+_[0-9a-zA-Z]+")
_KEY_ARN = re.compile(r"arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:key/mrk-[0-9a-f]{32}")
_JWT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_CLIENT_ID = re.compile(r"[0-9a-z]{1,128}")
# A refresh token is an encrypted JWT: five base64url segments.
_JWE = re.compile(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){4}")
# Replica provisioning and detaching run for minutes; each wait is capped by the run's time left.
_SETTLE_S = 1200.0
_TEARDOWN_S = 900.0


def _refused(call) -> tuple[str, str]:
    """(code, message) that ``call`` is refused with; an accepted call raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned keys {sorted(answer)!r}")


def _await(ctx, read, done, what: str, cap_s: float):
    """Poll ``read()`` until ``done(value)``, backing off from 1 s, within the run's time left."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(30.0, min(cap_s, left - 60.0))
    stop = time.monotonic() + budget
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: still {value!r} after {budget:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _or_missing(call, missing: str):
    """``call()``'s answer, or None when it is refused with ``missing``."""
    try:
        return call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == missing:
            return None
        raise


def _replica_state(idp, pool_id: str, region: str):
    rows = idp.list_user_pool_replicas(UserPoolId=pool_id)["UserPoolReplicas"]
    return next((row["Status"] for row in rows if row["RegionName"] == region), None)


def _schedule_key_deletion(kms, key_id: str):
    """Retire one Region's copy of the key; one already pending deletion is left as it is."""

    def retire() -> None:
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)

    return retire


def _remove_pool(ctx, idp, away_idp, pool_id: str, region: str):
    """Detach the replica, delete the pool, and wait until neither Region still holds it."""

    def remove() -> None:
        settled = _await(ctx, lambda: _replica_state(idp, pool_id, region),
                         lambda s: s != "CREATING", "the replica leaving CREATING", _TEARDOWN_S)
        if settled == "ACTIVE":
            idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=region, Status="INACTIVE")
            _await(ctx, lambda: _replica_state(idp, pool_id, region),
                   lambda s: s != "ACTIVE", "the replica leaving ACTIVE", _TEARDOWN_S)
        if _replica_state(idp, pool_id, region) == "INACTIVE":
            idp.delete_user_pool_replica(UserPoolId=pool_id, RegionName=region)
        _await(ctx, lambda: _replica_state(idp, pool_id, region),
               lambda s: s is None, "the replica to stop being listed", _TEARDOWN_S)
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        for side in (idp, away_idp):
            _await(ctx, lambda s=side: _or_missing(lambda: s.describe_user_pool(UserPoolId=pool_id),
                                                   "ResourceNotFoundException"),
                   lambda found: found is None, "the user pool to be gone", _TEARDOWN_S)

    return remove


def _key_for_both_regions(ctx, kms, away_kms, away_region: str) -> str:
    """A multi-Region key Cognito may use here and in ``away_region``; its ARN."""
    meta = kms.create_key(
        MultiRegion=True,
        Description=ctx.unique_name("sim2real-behav-revoke-mrk-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id = meta["KeyId"]
    ctx.on_cleanup(_schedule_key_deletion(kms, key_id))
    assert _KEY_ARN.fullmatch(meta["Arn"]), f"CreateKey returned an ARN of shape {meta['Arn'][:20]!r}..."
    partition = meta["Arn"].split(":")[1]
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdministers", "Effect": "Allow",
             "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "UserPoolDirectory", "Effect": "Allow",
             "Principal": {"Service": ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]},
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                        "kms:GenerateDataKeyWithoutPlaintext", "kms:DescribeKey"],
             "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}},
        ],
    })
    kms.put_key_policy(KeyId=key_id, PolicyName="default", Policy=policy)
    kms.replicate_key(KeyId=key_id, ReplicaRegion=away_region, Policy=policy,
                      Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])
    ctx.on_cleanup(_schedule_key_deletion(away_kms, key_id))
    _await(ctx, lambda: _or_missing(lambda: away_kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"],
                                    "NotFoundException"),
           lambda state: state == "Enabled", "the key's copy in the second Region", 120.0)
    return meta["Arn"]


def _refresh_sign_in(idp, pool_id: str, client_id: str, refresh: str) -> dict:
    return idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": refresh},
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """An INACTIVE replica Region refuses RevokeToken with OperationNotEnabledException and the token
    still refreshes; the primary Region revokes the same refresh token, which then stops refreshing.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-multi-region.html
    """
    # The replica needs a second Region of its own: us-east-1, or us-west-2 when running there.
    away = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    idp = ctx.client("cognito-idp")
    away_idp = ctx.client("cognito-idp", region=away)
    key_arn = _key_for_both_regions(ctx, ctx.client("kms"), ctx.client("kms", region=away), away)

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-revoke-pool-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_remove_pool(ctx, idp, away_idp, pool_id, away))
    assert _POOL_ID.fullmatch(pool_id), f"CreateUserPool returned an id of shape {pool_id[:12]!r}..."

    client = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="session-keeper",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        EnableTokenRevocation=True,
    )["UserPoolClient"]
    client_id = client["ClientId"]
    assert _CLIENT_ID.fullmatch(client_id), (
        f"CreateUserPoolClient returned a client id of shape {client_id[:6]!r}... ({len(client_id)} chars)"
    )
    assert client["EnableTokenRevocation"] is True, (
        f"the app client reports EnableTokenRevocation={client['EnableTokenRevocation']!r}"
    )

    username = "revoking-member"
    password = f"Rv-{secrets.token_hex(8)}4q!"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)
    session = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    refresh = session["RefreshToken"]
    assert _JWT.fullmatch(session["AccessToken"]), "the access token is not three base64url segments"
    assert _JWE.fullmatch(refresh or ""), "the refresh token is not five base64url segments"

    idp.create_user_pool_replica(UserPoolId=pool_id, RegionName=away)
    state = _await(ctx, lambda: _replica_state(idp, pool_id, away),
                   lambda s: s in ("ACTIVE", "INACTIVE"), "the replica to finish provisioning", _SETTLE_S)
    if state == "ACTIVE":
        idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=away, Status="INACTIVE")
        _await(ctx, lambda: _replica_state(idp, pool_id, away),
               lambda s: s == "INACTIVE", "the replica to become INACTIVE", _SETTLE_S)
    copied = _await(ctx, lambda: _or_missing(lambda: away_idp.describe_user_pool_client(
        UserPoolId=pool_id, ClientId=client_id)["UserPoolClient"], "ResourceNotFoundException"),
        lambda c: c is not None, "the app client in the replica Region", _SETTLE_S)
    assert copied["EnableTokenRevocation"] is True, (
        f"the replica's copy of the client reports EnableTokenRevocation={copied['EnableTokenRevocation']!r}"
    )

    got = _refused(lambda: away_idp.revoke_token(Token=refresh, ClientId=client_id))
    assert got == ("OperationNotEnabledException", _NOT_HERE), (
        f"RevokeToken in the INACTIVE replica Region answered {got!r}"
    )

    still = _refresh_sign_in(idp, pool_id, client_id, refresh)["AuthenticationResult"]
    assert _JWT.fullmatch(still["AccessToken"]), (
        "after the refused revocation the refresh token no longer mints an access token"
    )

    idp.revoke_token(Token=refresh, ClientId=client_id)
    gone = _refused(lambda: _refresh_sign_in(idp, pool_id, client_id, refresh))
    assert gone == ("NotAuthorizedException", _REVOKED), (
        f"refreshing with the token the primary Region revoked answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
