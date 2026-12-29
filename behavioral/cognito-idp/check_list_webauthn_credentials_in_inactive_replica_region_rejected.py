"""list-webauthn-credentials-in-inactive-replica-region-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-webauthn-credentials-in-inactive-replica-region-rejected"
GROUP = "replication"
SERVICES = ["cognito-idp"]

_REFUSED_HERE = (
    "OperationNotEnabledException",
    "This operation is not enabled in this region for this User Pool",
)
_SETTLE_S = 900.0  # a new replica provisions for several minutes before it reports INACTIVE
_UNLIST_S = 1200.0
_POOL_DELETE_S = 120.0
_KEY_COPY_S = 120.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error_of(call) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _wait_for(read, ok, budget_s: float, label: str):
    """Re-read until ``ok(value)``; raise quoting the last value once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last value {value!r}")
        time.sleep(2)


def _replica_state(idp, pool_id: str, region: str):
    """The replica's Status in ``region``, or None while it is unlisted."""
    token = None
    while True:
        page = idp.list_user_pool_replicas(UserPoolId=pool_id, **({"NextToken": token} if token else {}))
        for item in page["UserPoolReplicas"]:
            if item["RegionName"] == region:
                return item["Status"]
        token = page.get("NextToken")
        if not token:
            return None


def _drop_replica(idp, pool_id: str, region: str) -> None:
    """Wait out provisioning, step an ACTIVE replica down, delete it and wait until it is unlisted."""
    state = _wait_for(lambda: _replica_state(idp, pool_id, region), lambda s: s != "CREATING",
                      _SETTLE_S, "replica provisioned")
    if state == "ACTIVE":
        idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=region, Status="INACTIVE")
        state = _wait_for(lambda: _replica_state(idp, pool_id, region),
                          lambda s: s in ("INACTIVE", None), _SETTLE_S, "replica stepped down")
    if state == "INACTIVE":
        idp.delete_user_pool_replica(UserPoolId=pool_id, RegionName=region)
    _wait_for(lambda: _replica_state(idp, pool_id, region), lambda s: s is None, _UNLIST_S,
              "replica removed")


def _drop_pool(idp, pool_id: str) -> None:
    """Delete the user pool and wait until DescribeUserPool no longer finds it."""
    _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")()

    def absent() -> bool:
        try:
            idp.describe_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _wait_for(absent, bool, _POOL_DELETE_S, "user pool deleted")


def _key_policy(account: str) -> str:
    """Administration for this account and the encryption actions Cognito performs for its pools."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdmin", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{account}:root"}, "Action": "kms:*", "Resource": "*"},
            {"Sid": "CognitoUse", "Effect": "Allow",
             "Principal": {"Service": ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]},
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                        "kms:GenerateDataKeyWithoutPlaintext", "kms:DescribeKey"],
             "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": account}}},
        ],
    })


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """An INACTIVE replica user pool refuses ListWebAuthnCredentials for a primary-issued access token
    with OperationNotEnabledException, while the primary answers that token with an empty credential
    list; once the replica is ACTIVE it answers the same token as the primary does.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-multi-region.html
    """
    second = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    kms_home = ctx.client("kms")
    kms_second = ctx.client("kms", region=second)
    idp = ctx.client("cognito-idp")
    idp_second = ctx.client("cognito-idp", region=second)

    policy = _key_policy(ctx.account)
    key = kms_home.create_key(
        MultiRegion=True, Policy=policy,
        Description=ctx.unique_name("sim2real-passkeys-key-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id = key["KeyId"]
    ctx.on_cleanup(lambda k=key_id: kms_home.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))
    assert re.fullmatch(r"mrk-[0-9a-f]{32}", key_id), f"a multi-Region key id is shaped {key_id!r}"
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{key_id}", key["Arn"]), (
        f"the key ARN is shaped {key['Arn']!r}"
    )
    kms_home.replicate_key(KeyId=key_id, ReplicaRegion=second, Policy=policy,
                           Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])
    ctx.on_cleanup(lambda k=key_id: kms_second.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))
    _wait_for(lambda: kms_second.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"],
              lambda s: s == "Enabled", _KEY_COPY_S, "replica key enabled")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-passkeys-"),
        UserPoolTier="ESSENTIALS",
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key["Arn"]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda p=pool_id: _drop_pool(idp, p))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), f"the pool id is shaped {pool_id!r}"
    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="passkey-listing",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", app_id), f"the app client id is shaped {app_id!r}"

    member = ctx.unique_name("sim2real-passkeys-user-")
    secret = "Passkey-List-4w!"
    idp.admin_create_user(UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=member, Password=secret, Permanent=True)
    token = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=app_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": member, "PASSWORD": secret},
    )["AuthenticationResult"]["AccessToken"]
    assert re.fullmatch(r"[A-Za-z0-9_=-]+\.[A-Za-z0-9_=-]+\.[A-Za-z0-9_=-]+", token), (
        f"the access token is not a three-segment JWT ({token.count('.') + 1} segments)"
    )

    home = idp.list_web_authn_credentials(AccessToken=token)
    assert home["Credentials"] == [], f"a user with no passkey lists {home['Credentials']!r}"

    idp.create_user_pool_replica(UserPoolId=pool_id, RegionName=second)
    ctx.on_cleanup(lambda p=pool_id: _drop_replica(idp, p, second))
    settled = _wait_for(lambda: _replica_state(idp, pool_id, second),
                        lambda s: s not in ("CREATING", None), _SETTLE_S, "replica provisioned")
    assert settled == "INACTIVE", f"a new replica settled {settled!r}, expected 'INACTIVE'"

    def mirrored():
        try:
            return idp_second.admin_get_user(UserPoolId=pool_id, Username=member)["Username"]
        except ClientError as exc:
            return exc.response["Error"]["Code"]

    # The user directory reaches the replica eventually; the refusal is graded only once it has.
    _wait_for(mirrored, lambda u: u == member, _SETTLE_S, "user replicated")

    got = _error_of(lambda: idp_second.list_web_authn_credentials(AccessToken=token))
    assert got == _REFUSED_HERE, f"ListWebAuthnCredentials in the INACTIVE replica answered {got!r}"

    again = idp.list_web_authn_credentials(AccessToken=token)
    assert again["Credentials"] == [], (
        f"after the replica refusal the primary lists {again['Credentials']!r}"
    )

    # The control: the same token on the same replica once it is ACTIVE is not refused.
    idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=second, Status="ACTIVE")
    _wait_for(lambda: _replica_state(idp, pool_id, second), lambda s: s == "ACTIVE",
              min(_SETTLE_S, (ctx.time_left() or _SETTLE_S) / 3), "replica activated")

    def served():
        try:
            return idp_second.list_web_authn_credentials(AccessToken=token)["Credentials"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]

    # Activation reaches the replica's endpoint eventually; only the documented refusal is waited out.
    active = _wait_for(served, lambda v: v != _REFUSED_HERE, min(_SETTLE_S, (ctx.time_left() or _SETTLE_S) / 3),
                       "replica serves the token")
    assert active == [], f"ListWebAuthnCredentials in the ACTIVE replica answered {active!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
