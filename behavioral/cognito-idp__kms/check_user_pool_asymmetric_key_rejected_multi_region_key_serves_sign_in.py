"""user-pool-asymmetric-key-rejected-multi-region-key-serves-sign-in."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-pool-asymmetric-key-rejected-multi-region-key-serves-sign-in"
GROUP = "encryption-at-rest"
SERVICES = ["cognito-idp", "kms"]


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


def _policy_for_pools(account: str) -> str:
    """The account keeps full control; Cognito's service principals may use the key for this account."""
    use = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:DescribeKey",
           "kms:GenerateDataKeyWithoutPlainText"]
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Owner", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "CognitoUse", "Effect": "Allow",
             "Principal": {"Service": ["identitystore.amazonaws.com", "cognito-idp.amazonaws.com"]},
             "Action": use, "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": account}}},
        ],
    })


def _new_key(ctx, kms, purpose: str, **spec) -> dict:
    """A tagged key with the pool policy; its deletion is scheduled by the earliest-registered cleanup."""
    meta = kms.create_key(Description=f"sim2real user pool {purpose}",
                          Policy=_policy_for_pools(ctx.account),
                          Tags=[{"TagKey": "sim2real", "TagValue": CHECK}], **spec)["KeyMetadata"]

    _on_cleanup(ctx, lambda kid=meta["KeyId"]: _retire(kms, kid))
    return meta


def _retire(kms, key_id: str) -> None:
    """Schedule the key's deletion at the shortest window unless it is already scheduled."""
    state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    if state not in ("PendingDeletion", "PendingReplicaDeletion"):
        _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7)


def _replica_in(ctx, primary_arn: str, region: str) -> dict:
    """ReplicateKey of the primary into ``region``, polled until the replica is Enabled."""
    remote = ctx.client("kms", region=region)
    meta = ctx.client("kms").replicate_key(
        KeyId=primary_arn, ReplicaRegion=region, Policy=_policy_for_pools(ctx.account),
        Description="sim2real user pool replica key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["ReplicaKeyMetadata"]
    _on_cleanup(ctx, lambda kid=meta["KeyId"]: _retire(remote, kid))
    deadline = time.monotonic() + max(15.0, min(300.0, (ctx.time_left() or 300.0) - 120.0))
    while True:
        state = remote.describe_key(KeyId=meta["Arn"])["KeyMetadata"]["KeyState"]
        if state == "Enabled":
            return meta
        if time.monotonic() > deadline:
            raise AssertionError(f"the replica key is {state!r}, not Enabled, at the deadline")
        time.sleep(2)


def _remove_pool(ctx, idp, pool_id: str) -> None:
    """DeleteUserPool, then poll DescribeUserPool to not-found so no key is retired under a live pool."""
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 60.0) - 5.0))
    while True:
        try:
            idp.describe_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("user pool still describes after DeleteUserPool at the deadline")
        time.sleep(2)


def _names_listed(idp) -> set:
    """Every user pool name in the Region, read across all pages."""
    names, kwargs = set(), {"MaxResults": 60}
    while True:
        page = idp.list_user_pools(**kwargs)
        names |= {p["Name"] for p in page["UserPools"]}
        if not page.get("NextToken"):
            return names
        kwargs["NextToken"] = page["NextToken"]


def _listed_once(ctx, idp, name: str) -> set:
    """The pool names ListUserPools returns, polled until ``name`` is among them."""
    deadline = time.monotonic() + max(15.0, min(90.0, (ctx.time_left() or 90.0) - 90.0))
    while True:
        listed = _names_listed(idp)
        if name in listed or time.monotonic() > deadline:
            return listed
        time.sleep(2)


def _pool_with_key(ctx, idp, name: str, key_arn: str) -> str:
    """CreateUserPool under ``key_arn``, retrying a bounded few times while the key policy settles."""
    pause = 1.0
    for attempt in range(1, 9):
        try:
            pid = idp.create_user_pool(
                PoolName=name, UserPoolTags={"sim2real": CHECK},
                KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_arn},
            )["UserPool"]["Id"]
        except ClientError as exc:
            settling = exc.response["Error"]["Code"] == "InvalidParameterException"
            if not settling or attempt == 8 or (ctx.time_left() or 300.0) < 40.0:
                raise
            time.sleep(pause)
            pause = min(2 * pause, 8.0)
            continue
        _on_cleanup(ctx, lambda p=pid: _remove_pool(ctx, idp, p))
        return pid
    raise AssertionError("CreateUserPool under the multi-Region key never returned a pool")


def _refused(ctx, idp, name: str, key_arn: str, what: str) -> tuple:
    """``(code, message)`` of the CreateUserPool expected to fail; a pool it makes anyway is removed."""
    try:
        pid = idp.create_user_pool(
            PoolName=name, UserPoolTags={"sim2real": CHECK},
            KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_arn},
        )["UserPool"]["Id"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    _on_cleanup(ctx, lambda p=pid: _remove_pool(ctx, idp, p))
    raise AssertionError(f"CreateUserPool accepted {what} for encryption at rest")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A pool encrypts at rest only under a symmetric key in its own Region: CreateUserPool refuses an
    RSA key and the replica of a multi-Region key in another Region, while that key's primary in the
    pool's Region is accepted and the pool signs in its users.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/data-protection.html
    """
    _FAILED_TEARDOWNS.clear()
    idp, kms = ctx.client("cognito-idp"), ctx.client("kms")

    rsa = _new_key(ctx, kms, "asymmetric key", KeySpec="RSA_2048", KeyUsage="ENCRYPT_DECRYPT")
    mrk = _new_key(ctx, kms, "multi-Region key", MultiRegion=True)
    assert (rsa["KeySpec"], mrk["KeySpec"], mrk["MultiRegion"]) == (
        "RSA_2048", "SYMMETRIC_DEFAULT", True), (
        f"CreateKey returned specs {rsa['KeySpec']!r} and {mrk['KeySpec']!r}, multi-Region "
        f"{mrk.get('MultiRegion')!r}"
    )
    assert mrk["KeyId"].startswith("mrk-"), (
        f"a multi-Region key id starts with mrk-, got one of length {len(mrk['KeyId'])}"
    )

    away = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    replica = _replica_in(ctx, mrk["Arn"], away)
    assert (replica["KeyId"], replica["MultiRegionConfiguration"]["MultiRegionKeyType"]) == (
        mrk["KeyId"], "REPLICA"), (
        f"ReplicateKey returned a key id equal to the primary's: {replica['KeyId'] == mrk['KeyId']!r}, "
        f"type {replica['MultiRegionConfiguration'].get('MultiRegionKeyType')!r}"
    )

    good_name = ctx.unique_name("sim2real-mrk-pool-")
    pool = _pool_with_key(ctx, idp, good_name, mrk["Arn"])
    conf = idp.describe_user_pool(UserPoolId=pool)["UserPool"].get("KeyConfiguration")
    assert conf == {"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": mrk["Arn"]}, (
        f"the pool under the multi-Region key describes KeyType {(conf or {}).get('KeyType')!r}, "
        f"key ARN matches: {(conf or {}).get('KmsKeyArn') == mrk['Arn']!r}"
    )

    app = idp.create_user_pool_client(
        UserPoolId=pool, ClientName="sim2real-signin",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = "reader-" + secrets.token_hex(6)
    secret = "Aa1!" + secrets.token_urlsafe(18)
    idp.admin_create_user(UserPoolId=pool, Username=user, MessageAction="SUPPRESS",
                          UserAttributes=[{"Name": "given_name", "Value": "Martha"}])
    idp.admin_set_user_password(UserPoolId=pool, Username=user, Password=secret, Permanent=True)
    session = idp.admin_initiate_auth(
        UserPoolId=pool, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": secret},
    )["AuthenticationResult"]
    profile = idp.get_user(AccessToken=session["AccessToken"])
    attrs = {a["Name"]: a["Value"] for a in profile["UserAttributes"]}
    assert (profile["Username"], attrs.get("given_name")) == (user, "Martha"), (
        f"GetUser with the issued token returned username matching: {profile['Username'] == user!r}, "
        f"given_name {attrs.get('given_name')!r}"
    )

    bad_name = ctx.unique_name("sim2real-rsa-pool-")
    got = _refused(ctx, idp, bad_name, rsa["Arn"], "an asymmetric key")
    expected = ("InvalidParameterException",
                f"KMS Key {rsa['Arn']} does not meet expected KeySpec:SYMMETRIC_DEFAULT.")
    assert got == expected, (
        f"CreateUserPool with the RSA key answered code {got[0]!r}, message "
        f"{got[1].replace(ctx.account, '<account>')!r}"
    )

    far_name = ctx.unique_name("sim2real-replica-pool-")
    got = _refused(ctx, idp, far_name, replica["Arn"], "a key in another Region")
    expected = ("InvalidParameterException", f"KMS Key {replica['Arn']} does not exist")
    assert got == expected, (
        f"CreateUserPool with the replica key in {away} answered code {got[0]!r}, message "
        f"{got[1].replace(ctx.account, '<account>')!r}"
    )

    listed = _listed_once(ctx, idp, good_name)
    assert (good_name in listed, bad_name in listed, far_name in listed) == (True, False, False), (
        f"ListUserPools shows the accepted pool: {good_name in listed!r}, the RSA-key one: "
        f"{bad_name in listed!r}, the replica-key one: {far_name in listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
