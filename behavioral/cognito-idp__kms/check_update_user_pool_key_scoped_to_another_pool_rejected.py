"""update-user-pool-key-scoped-to-another-pool-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-user-pool-key-scoped-to-another-pool-rejected"
GROUP = "encryption-at-rest"
SERVICES = ["cognito-idp", "kms"]

_CRYPTO_ACTIONS = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                   "kms:GenerateDataKeyWithoutPlainText"]
_SERVICE_PRINCIPALS = ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _admin_statement(account: str, partition: str) -> dict:
    return {"Sid": "OwnerAdministers", "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
            "Action": "kms:*", "Resource": "*"}


def _scoped_policy(account: str, partition: str, pool_arn: str) -> str:
    """Owner administration plus Cognito use limited to the one user pool ``pool_arn``."""
    return json.dumps({"Version": "2012-10-17", "Statement": [
        _admin_statement(account, partition),
        {"Sid": "PoolEncrypts", "Effect": "Allow", "Principal": {"Service": _SERVICE_PRINCIPALS},
         "Action": _CRYPTO_ACTIONS, "Resource": "*",
         "Condition": {"ArnEquals": {"aws:SourceArn": [pool_arn]},
                       "StringEquals": {"aws:SourceAccount": [account]},
                       "StringLike": {"kms:EncryptionContext:aws:cognito-idp:userpool-arn": pool_arn}}},
        {"Sid": "PoolDescribes", "Effect": "Allow", "Principal": {"Service": _SERVICE_PRINCIPALS},
         "Action": ["kms:DescribeKey"], "Resource": "*",
         "Condition": {"ArnEquals": {"aws:SourceArn": [pool_arn]},
                       "StringEquals": {"aws:SourceAccount": [account]}}},
    ]})


def _schedule_key_deletion(kms, key_id: str) -> None:
    if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


def _delete_pool_and_wait(idp, pool_id: str, budget_s: float = 45.0) -> None:
    """Delete the pool, then read until it is gone, so the key is scheduled only afterwards."""
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            idp.describe_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"user pool still readable {budget_s}s after DeleteUserPool")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) of the refusal ``fn`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected UpdateUserPool to be refused, but it returned {result!r}")


def _signed_in_name(idp, pool_id: str, client_id: str, username: str, password: str):
    tokens = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    me = idp.get_user(AccessToken=tokens["AccessToken"])
    return me["Username"], {a["Name"]: a["Value"] for a in me["UserAttributes"]}.get("name")


def _add_member(idp, pool_id: str, display: str) -> tuple[str, str]:
    username = "member-" + uuid.uuid4().hex[:10]
    password = "Kc-" + uuid.uuid4().hex + "Qq7!"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
                          UserAttributes=[{"Name": "name", "Value": display}])
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)
    return username, password


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateUserPool refuses a customer managed key whose policy lets Cognito use it only for
    another pool, and leaves the AWS owned key; scoped to this pool, the update applies and
    users created before and after it sign in.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/data-protection.html
    """
    idp, kms = ctx.client("cognito-idp"), ctx.client("kms")

    meta = kms.create_key(Description="sim2real user pool key switched in by UpdateUserPool",
                          Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    key_id, key_arn = meta["KeyId"], meta["Arn"]
    ctx.on_cleanup(lambda: _schedule_key_deletion(kms, key_id))
    partition = key_arn.split(":")[1]

    pool = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-xsvc-rekey-"),
                                UserPoolTags={"sim2real": CHECK})["UserPool"]
    pool_id, pool_arn = pool["Id"], pool["Arn"]
    ctx.on_cleanup(lambda: _delete_pool_and_wait(idp, pool_id))
    before = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("KeyConfiguration")
    assert before == {"KeyType": "AWS_OWNED_KEY"}, (
        f"a pool created without a key reports KeyConfiguration {before!r}")

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="rekey-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    early_user, early_pw = _add_member(idp, pool_id, "Early Member")
    assert _signed_in_name(idp, pool_id, client_id, early_user, early_pw) == (
        early_user, "Early Member"), "the member created under the AWS owned key cannot sign in"

    # The grant names a pool ARN in this account and Region that is not this pool.
    other_pool_arn = pool_arn.rsplit("/", 1)[0] + f"/{ctx.region}_" + "Zz" + uuid.uuid4().hex[:7]
    kms.put_key_policy(KeyId=key_id, PolicyName="default",
                       Policy=_scoped_policy(ctx.account, partition, other_pool_arn))
    cmk = {"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_arn}

    refused = _refusal(lambda: idp.update_user_pool(UserPoolId=pool_id, KeyConfiguration=cmk))
    assert refused == ("InvalidParameterException",
                       f"Cognito is not authorized to perform: kms:DescribeKey on KMS Key {key_arn} "
                       "because the resource does not exist in this Region, no resource-based "
                       "policies allow access, or a resource-based policy explicitly denies "
                       "access"), (
        f"UpdateUserPool with a key scoped to another pool returned {refused!r}")
    kept = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("KeyConfiguration")
    assert kept == {"KeyType": "AWS_OWNED_KEY"}, (
        f"after the refused update the pool reports KeyConfiguration {kept!r}")

    kms.put_key_policy(KeyId=key_id, PolicyName="default",
                       Policy=_scoped_policy(ctx.account, partition, pool_arn))
    for attempt in range(10):
        try:
            idp.update_user_pool(UserPoolId=pool_id, KeyConfiguration=cmk)
            break
        except ClientError as exc:
            # A replaced key policy can take a moment to reach Cognito.
            if exc.response["Error"]["Code"] != refused[0] or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    after = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("KeyConfiguration")
    assert after == cmk, f"after the scoped update the pool reports KeyConfiguration {after!r}"

    assert _signed_in_name(idp, pool_id, client_id, early_user, early_pw) == (
        early_user, "Early Member"), "the member created before the key switch cannot sign in"
    late_user, late_pw = _add_member(idp, pool_id, "Late Member")
    assert _signed_in_name(idp, pool_id, client_id, late_user, late_pw) == (
        late_user, "Late Member"), "a member created after the key switch cannot sign in"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
