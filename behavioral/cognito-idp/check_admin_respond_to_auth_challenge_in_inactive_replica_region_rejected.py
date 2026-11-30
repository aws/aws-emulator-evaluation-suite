"""admin-respond-to-auth-challenge-in-inactive-replica-region-rejected."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-respond-to-auth-challenge-in-inactive-replica-region-rejected"
GROUP = "multi-region-replication"
SERVICES = ["cognito-idp"]

_REFUSAL = "This operation is not enabled in this region for this User Pool"
# A replica can stay CREATING for many minutes; teardown keeps its own floor under the cleanup budget.
_REPLICA_WAIT_S = 1200.0
_TEARDOWN_FLOOR_S = 600.0


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {sorted(answer)!r}")


def _wait_for(ctx, read, done, what: str, floor_s: float = 30.0):
    """Poll ``read()`` until ``done(value)``, backing off from 2 s; raise naming the last value."""
    left = ctx.time_left()
    room = _REPLICA_WAIT_S if left is None else min(_REPLICA_WAIT_S, left - 300.0)
    deadline = time.monotonic() + max(floor_s, room)
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _present(read, not_found: str):
    """``read()``'s answer, or None while it raises ``not_found``."""
    try:
        return read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == not_found:
            return None
        raise


def _replica_status(idp, pool_id: str, region: str):
    replicas = idp.list_user_pool_replicas(UserPoolId=pool_id)["UserPoolReplicas"]
    return next((r["Status"] for r in replicas if r["RegionName"] == region), None)


def _schedule_key_deletion(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _drop_pool(ctx, idp, replica_idp, pool_id: str, region: str) -> None:
    """Delete the replica, then the pool, and return only once both Regions report it gone."""
    if _present(lambda: _replica_status(idp, pool_id, region), "ResourceNotFoundException"):
        _wait_for(ctx, lambda: _replica_status(idp, pool_id, region),
                  lambda s: s in (None, "ACTIVE", "INACTIVE", "DELETING"), "the replica to settle", _TEARDOWN_FLOOR_S)
        if _replica_status(idp, pool_id, region) == "ACTIVE":
            idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=region, Status="INACTIVE")
            _wait_for(ctx, lambda: _replica_status(idp, pool_id, region),
                      lambda s: s != "ACTIVE", "the replica to leave ACTIVE", _TEARDOWN_FLOOR_S)
        if _replica_status(idp, pool_id, region) == "INACTIVE":
            idp.delete_user_pool_replica(UserPoolId=pool_id, RegionName=region)
        _wait_for(ctx, lambda: _replica_status(idp, pool_id, region),
                  lambda s: s is None, "the replica to be deleted", _TEARDOWN_FLOOR_S)
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for client in (idp, replica_idp):
        _wait_for(ctx, lambda c=client: _present(lambda: c.describe_user_pool(UserPoolId=pool_id),
                                                 "ResourceNotFoundException"),
                  lambda pool: pool is None, "the user pool to be gone", _TEARDOWN_FLOOR_S)


def _multi_region_key(ctx, kms, replica_kms, replica_region: str) -> str:
    """A multi-Region symmetric key Cognito may use, replicated into ``replica_region``."""
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdministers", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "UserPoolEncryption", "Effect": "Allow",
             "Principal": {"Service": ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]},
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                        "kms:GenerateDataKeyWithoutPlaintext", "kms:DescribeKey"],
             "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}},
        ],
    })
    meta = kms.create_key(
        MultiRegion=True, Policy=policy, Description="sim2real user pool replication key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id = meta["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _schedule_key_deletion(kms, k))
    kms.replicate_key(KeyId=key_id, ReplicaRegion=replica_region, Policy=policy,
                      Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])
    ctx.on_cleanup(lambda k=key_id: _schedule_key_deletion(replica_kms, k))
    _wait_for(ctx, lambda: _present(lambda: replica_kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"],
                                    "NotFoundException"),
              lambda state: state == "Enabled", "the replica key to be enabled")
    return meta["Arn"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An INACTIVE replica Region refuses AdminRespondToAuthChallenge, leaving the user unchanged,
    while the primary Region answers the same challenge with tokens.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-multi-region.html
    """
    # A replica must live in a second Region; us-east-1 is the pair for any other region.
    replica_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    idp = ctx.client("cognito-idp")
    replica_idp = ctx.client("cognito-idp", region=replica_region)
    key_arn = _multi_region_key(ctx, ctx.client("kms"), ctx.client("kms", region=replica_region),
                                replica_region)

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-mrr-chal-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda p=pool_id: _drop_pool(ctx, idp, replica_idp, p, replica_region))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="admin-console",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        AuthSessionValidity=15,
    )["UserPoolClient"]["ClientId"]
    username = "replica-operator"
    temporary = f"Tmp-{secrets.token_hex(8)}9a"
    idp.admin_create_user(UserPoolId=pool_id, Username=username,
                          TemporaryPassword=temporary, MessageAction="SUPPRESS")

    idp.create_user_pool_replica(UserPoolId=pool_id, RegionName=replica_region)
    status = _wait_for(ctx, lambda: _replica_status(idp, pool_id, replica_region),
                       lambda s: s in ("ACTIVE", "INACTIVE"), "the replica to finish creating")
    if status == "ACTIVE":
        idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=replica_region,
                                     Status="INACTIVE")
        _wait_for(ctx, lambda: _replica_status(idp, pool_id, replica_region),
                  lambda s: s == "INACTIVE", "the replica to become INACTIVE")
    replicated = _wait_for(
        ctx, lambda: _present(lambda: replica_idp.admin_get_user(UserPoolId=pool_id, Username=username),
                              "ResourceNotFoundException"),
        lambda user: user is not None, "the user to reach the replica Region")
    assert replicated["UserStatus"] == "FORCE_CHANGE_PASSWORD", (
        f"the replica holds the user as {replicated['UserStatus']!r}, expected FORCE_CHANGE_PASSWORD"
    )
    _wait_for(ctx, lambda: _present(lambda: replica_idp.describe_user_pool_client(
        UserPoolId=pool_id, ClientId=client_id), "ResourceNotFoundException"),
        lambda c: c is not None, "the app client to reach the replica Region")

    started = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": temporary},
    )
    assert started["ChallengeName"] == "NEW_PASSWORD_REQUIRED", (
        f"first sign-in answered challenge {started.get('ChallengeName')!r}, expected NEW_PASSWORD_REQUIRED"
    )
    answer = {
        "UserPoolId": pool_id, "ClientId": client_id, "ChallengeName": "NEW_PASSWORD_REQUIRED",
        "Session": started["Session"],
        "ChallengeResponses": {"USERNAME": username, "NEW_PASSWORD": f"Perm-{secrets.token_hex(8)}7b"},
    }

    got = _refusal(lambda: replica_idp.admin_respond_to_auth_challenge(**answer))
    assert got == ("OperationNotEnabledException", _REFUSAL), (
        f"the INACTIVE replica answered {got!r}, expected ('OperationNotEnabledException', {_REFUSAL!r})"
    )
    unchanged = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert unchanged == "FORCE_CHANGE_PASSWORD", (
        f"after the refused answer the user is {unchanged!r}, expected FORCE_CHANGE_PASSWORD"
    )

    tokens = idp.admin_respond_to_auth_challenge(**answer).get("AuthenticationResult") or {}
    assert tokens.get("AccessToken") and tokens.get("TokenType") == "Bearer", (
        f"the primary Region's answer carried {sorted(tokens)!r}, expected an access token of type Bearer"
    )
    signed_in = idp.get_user(AccessToken=tokens["AccessToken"])["Username"]
    assert signed_in == username, f"the issued access token belongs to {signed_in!r}, expected {username!r}"
    final = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert final == "CONFIRMED", f"after the primary's answer the user is {final!r}, expected CONFIRMED"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
