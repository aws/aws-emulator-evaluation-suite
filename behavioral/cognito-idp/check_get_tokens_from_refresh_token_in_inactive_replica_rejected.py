"""get-tokens-from-refresh-token-in-inactive-replica-rejected."""
from __future__ import annotations

import base64
import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-tokens-from-refresh-token-in-inactive-replica-rejected"
GROUP = "multi-region-replication"
SERVICES = ["cognito-idp"]

_NOT_HERE = "This operation is not enabled in this region for this User Pool"
_HAS_REPLICAS = (
    "Cannot delete user pool that has secondary replicas. "
    "Please delete all replicas before deleting the user pool."
)


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(answer)!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _poll(read, done, what, budget_s):
    """Read until done(value) holds; back off from 2 s and raise with the last value at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not observed within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _budget(ctx, cap):
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 240.0))


def _payload(jwt):
    part = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def _cmk_policy(account):
    # The account administers the key; the user pool service principals encrypt with it.
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdmin", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{account}:root"}, "Action": "kms:*", "Resource": "*"},
            {"Sid": "PoolEncryption", "Effect": "Allow",
             "Principal": {"Service": ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]},
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                        "kms:GenerateDataKeyWithoutPlaintext", "kms:DescribeKey"],
             "Resource": "*"},
        ],
    })


def _schedule_deletion(kms, key_id):
    def undo():
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    return undo


def _replica_state(idp, pool_id, region):
    for row in idp.list_user_pool_replicas(UserPoolId=pool_id).get("UserPoolReplicas", []):
        if row["RegionName"] == region:
            return row["Status"]
    return None


def _pool_absent(idp, pool_id):
    try:
        idp.describe_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _remove_replica(idp, far, pool_id, region):
    """Deactivate the replica if active, delete it, then wait until neither Region holds it."""
    def undo():
        state = _poll(lambda: _replica_state(idp, pool_id, region),
                      lambda s: s not in ("CREATING", "PENDING_CREATE", "UPDATING"),
                      "the replica leaving its transitional state", 900)
        if state == "ACTIVE":
            idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=region, Status="INACTIVE")
            _poll(lambda: _replica_state(idp, pool_id, region), lambda s: s == "INACTIVE",
                  "the replica returning to INACTIVE", 600)
        if _replica_state(idp, pool_id, region) is not None:
            try:
                idp.delete_user_pool_replica(UserPoolId=pool_id, RegionName=region)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        _poll(lambda: _replica_state(idp, pool_id, region), lambda s: s is None,
              "the replica leaving the replica list", 1200)
        _poll(lambda: _pool_absent(far, pool_id), bool, "the second Region dropping the pool", 600)
    return undo


def _remove_pool(idp, pool_id):
    """Delete the pool, waiting while a replica removal is still in progress, then confirm it is gone."""
    def undo():
        pause = 2.0
        for attempt in range(10):
            try:
                idp.delete_user_pool(UserPoolId=pool_id)
                break
            except ClientError as exc:
                err = exc.response["Error"]
                if err["Code"] == "ResourceNotFoundException":
                    return
                if (err["Code"], err.get("Message")) != ("InvalidParameterException", _HAS_REPLICAS) \
                        or attempt == 9:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 60.0)
        _poll(lambda: _pool_absent(idp, pool_id), bool, "the pool deletion", 300)
    return undo


def _second_region(home):
    # Multi-Region user pools replicate only to the Regions the feature supports; us-east-1 is one,
    # and us-west-2 stands in for a pool whose home is us-east-1.
    return "us-east-1" if home != "us-east-1" else "us-west-2"


def _assert_key_arn(ctx, key_arn):
    """A multi-Region key's ARN names this Region and account and a key id with the mrk- prefix."""
    assert re.fullmatch(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/mrk-[0-9a-f]{{32}}", key_arn), (
        "CreateKey with MultiRegion returned an Arn not of the form arn:<partition>:kms:<region>:<account>:key/mrk-<hex>")


def _assert_pool_id(ctx, pool_id):
    """A user pool id is <region>_<suffix> (UserPoolIdType)."""
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"CreateUserPool returned an Id of length {len(pool_id)} not of the form <region>_<suffix>")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """An INACTIVE replica refuses GetTokensFromRefreshToken with OperationNotEnabledException while the
    primary redeems the same refresh token; once the replica is ACTIVE it redeems it too.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-multi-region.html
    """
    idp = ctx.client("cognito-idp")
    far_region = _second_region(ctx.region)
    far = ctx.client("cognito-idp", region=far_region)
    kms = ctx.client("kms")
    far_kms = ctx.client("kms", region=far_region)

    policy = _cmk_policy(ctx.account)
    key = kms.create_key(
        MultiRegion=True, Policy=policy,
        Description=ctx.unique_name("sim2real-behav-cip-rtk-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_schedule_deletion(kms, key["KeyId"]))
    _assert_key_arn(ctx, key["Arn"])
    kms.replicate_key(KeyId=key["KeyId"], ReplicaRegion=far_region, Policy=policy,
                      Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])
    ctx.on_cleanup(_schedule_deletion(far_kms, key["KeyId"]))
    _poll(lambda: far_kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]["KeyState"],
          lambda s: s == "Enabled", "the replica key becoming Enabled", 120)

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cip-rtk-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key["Arn"]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_remove_pool(idp, pool_id))
    _assert_pool_id(ctx, pool_id)

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-behav-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[\w+]{1,128}", client_id), (
        f"CreateUserPoolClient returned a ClientId of length {len(client_id)} off its model pattern (ClientIdType)")
    member = ctx.unique_name("sim2real-behav-holder-")
    idp.admin_create_user(UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=member),
                             "UserNotFoundException", "ResourceNotFoundException"))
    secret = "Rt9!" + secrets.token_hex(12)
    idp.admin_set_user_password(UserPoolId=pool_id, Username=member, Password=secret, Permanent=True)

    signed_in = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": member, "PASSWORD": secret},
    )["AuthenticationResult"]
    refresh = signed_in["RefreshToken"]
    sub = _payload(signed_in["AccessToken"])["sub"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", sub), (
        f"the access token's sub of length {len(sub)} is not a UUID")
    assert isinstance(refresh, str) and refresh, "AdminInitiateAuth returned no refresh token"

    idp.create_user_pool_replica(UserPoolId=pool_id, RegionName=far_region)
    ctx.on_cleanup(_remove_replica(idp, far, pool_id, far_region))
    settled = _poll(lambda: _replica_state(idp, pool_id, far_region),
                    lambda s: s not in (None, "CREATING", "PENDING_CREATE"),
                    "the new replica settling", _budget(ctx, 900))
    assert settled == "INACTIVE", f"a new replica settled as {settled!r}, not INACTIVE"

    def client_served():
        try:
            return far.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)["UserPoolClient"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    # The replica describes the same app client first, so the refusal is not an unknown client.
    seen = _poll(client_served, bool, "the replica serving the app client", _budget(ctx, 300))
    assert seen["ClientId"] == client_id, "the replica described a different app client"

    refused = _refusal(lambda: far.get_tokens_from_refresh_token(RefreshToken=refresh, ClientId=client_id))
    assert refused == ("OperationNotEnabledException", _NOT_HERE), (
        f"GetTokensFromRefreshToken in the INACTIVE replica answered {refused!r}"
    )

    home = idp.get_tokens_from_refresh_token(RefreshToken=refresh, ClientId=client_id)["AuthenticationResult"]
    home_claims = _payload(home["AccessToken"])
    assert (home_claims.get("sub"), home_claims.get("client_id")) == (sub, client_id), (
        "the primary redeemed the refresh token for a different user or client"
    )
    profile = idp.get_user(AccessToken=home["AccessToken"])
    assert profile["Username"] == member, f"the primary's refreshed token named {profile['Username']!r}"

    idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=far_region, Status="ACTIVE")
    active = _poll(lambda: _replica_state(idp, pool_id, far_region), lambda s: s == "ACTIVE",
                   "the replica becoming ACTIVE", _budget(ctx, 600))
    assert active == "ACTIVE", f"the replica reads {active!r} after activation"

    # Activation reaches the replica Region after the list shows ACTIVE; retry only that refusal.
    pause, redeemed, last = 2.0, None, None
    for _ in range(10):
        try:
            redeemed = far.get_tokens_from_refresh_token(
                RefreshToken=refresh, ClientId=client_id)["AuthenticationResult"]
            break
        except ClientError as exc:
            last = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
            if last != ("OperationNotEnabledException", _NOT_HERE):
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)
    assert redeemed is not None, f"the ACTIVE replica kept refusing the refresh token: last {last!r}"
    far_claims = _payload(redeemed["AccessToken"])
    assert (far_claims.get("sub"), far_claims.get("client_id"), far_claims.get("token_use")) == (
        sub, client_id, "access"), (
        f"the replica's token carries sub/client/use for another principal: token_use {far_claims.get('token_use')!r}"
    )
    assert "RefreshToken" not in redeemed, "a client without rotation was issued a new refresh token"
    again = idp.get_user(AccessToken=redeemed["AccessToken"])
    assert again["Username"] == member, f"the replica's access token resolves to {again['Username']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
