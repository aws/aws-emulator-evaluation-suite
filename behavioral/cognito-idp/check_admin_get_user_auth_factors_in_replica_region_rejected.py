"""admin-get-user-auth-factors-in-replica-region-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-get-user-auth-factors-in-replica-region-rejected"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A replica user pool serves AdminGetUser for a replicated user yet refuses AdminGetUserAuthFactors
    with OperationNotEnabledException, while the primary Region answers it with the user's factors.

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
        Description=ctx.unique_name("sim2real-authfactors-key-"),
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
        PoolName=ctx.unique_name("sim2real-authfactors-"),
        UserPoolTier="ESSENTIALS",
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key["Arn"]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda p=pool_id: _drop_pool(idp, p))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), f"the pool id is shaped {pool_id!r}"

    member = ctx.unique_name("sim2real-factors-user-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "given_name", "Value": "Mary"}],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=member, Password="Factors-Read-9q!",
                                Permanent=True)

    home = idp.admin_get_user_auth_factors(UserPoolId=pool_id, Username=member)
    assert home["Username"] == member, f"the primary answered for {home.get('Username')!r}"
    assert home.get("ConfiguredUserAuthFactors") == ["PASSWORD"], (
        f"a password-only user lists factors {home.get('ConfiguredUserAuthFactors')!r}"
    )

    idp.create_user_pool_replica(UserPoolId=pool_id, RegionName=second)
    ctx.on_cleanup(lambda p=pool_id: _drop_replica(idp, p, second))
    settled = _wait_for(lambda: _replica_state(idp, pool_id, second),
                        lambda s: s not in ("CREATING", None), _SETTLE_S, "replica provisioned")
    assert settled == "INACTIVE", f"a new replica settled {settled!r}, expected 'INACTIVE'"

    def mirrored():
        try:
            user = idp_second.admin_get_user(UserPoolId=pool_id, Username=member)
        except ClientError as exc:
            return exc.response["Error"]["Code"]
        return {a["Name"]: a["Value"] for a in user["UserAttributes"]}

    # The user directory reaches the replica eventually; the refusal is graded only once it has.
    seen = _wait_for(mirrored, lambda u: isinstance(u, dict), _SETTLE_S, "user replicated")
    assert seen.get("given_name") == "Mary", f"the replica serves the user with {seen!r}"

    got = _error_of(lambda: idp_second.admin_get_user_auth_factors(UserPoolId=pool_id, Username=member))
    assert got == _REFUSED_HERE, f"AdminGetUserAuthFactors in the replica answered {got!r}"

    again = idp.admin_get_user_auth_factors(UserPoolId=pool_id, Username=member)
    assert again.get("ConfiguredUserAuthFactors") == ["PASSWORD"], (
        f"after the replica refusal the primary lists {again.get('ConfiguredUserAuthFactors')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
