"""user-pool-with-a-key-cognito-may-not-use-rejected."""
from __future__ import annotations

import json
import re
import time


from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-pool-with-a-key-cognito-may-not-use-rejected"
GROUP = "encryption-at-rest"
SERVICES = ["cognito-idp", "kms"]


def _key_policy(account: str, *, cognito: bool) -> str:
    """Account administration, plus the Cognito and Identity Store use the guide requires."""
    statements = [{
        "Sid": "AccountAdministers", "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "kms:*", "Resource": "*",
    }]
    if cognito:
        statements.append({
            "Sid": "CognitoUsesKey", "Effect": "Allow",
            "Principal": {"Service": ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]},
            "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                       "kms:GenerateDataKeyWithoutPlainText", "kms:DescribeKey"],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        })
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _create_key(ctx, kms, policy: str) -> str:
    """A symmetric key scheduled for deletion by a cleanup that runs after every pool using it."""
    meta = kms.create_key(
        Description="sim2real user pool encryption at rest", Policy=policy,
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id = meta["KeyId"]
    ctx.on_cleanup(lambda: _schedule_key_deletion(kms, key_id))
    key_shape = (rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
                 r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    assert re.fullmatch(key_shape, meta["Arn"]), (
        f"CreateKey returned an Arn of length {len(meta['Arn'])} that is not a key ARN in this "
        f"Region and account"
    )
    return meta["Arn"]


def _schedule_key_deletion(kms, key_id: str) -> None:
    state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    if state != "PendingDeletion":
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


def _delete_pool(idp, pool_id: str, budget_s: float = 45.0) -> None:
    """Delete the pool and wait until it is gone, so its key outlives every use of it."""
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


def _pool_names(idp) -> set:
    names = set()
    for page in idp.get_paginator("list_user_pools").paginate(MaxResults=60):
        names.update(p["Name"] for p in page["UserPools"])
    return names


def _refused_create(ctx, idp, **request) -> tuple:
    """``(code, message)`` of a refused CreateUserPool; a pool created anyway is deleted, then raises."""
    try:
        made = idp.create_user_pool(**request)["UserPool"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    ctx.on_cleanup(lambda pid=made["Id"]: _delete_pool(idp, pid))
    raise AssertionError(f"CreateUserPool was expected to be refused but created {made['Name']!r}")


def _create_after_grant(idp, request: dict, *, refused: tuple, budget_s: float = 60.0) -> dict:
    """CreateUserPool, retried only while the new key policy grant has not yet propagated."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    for _ in range(10):
        try:
            return idp.create_user_pool(**request)["UserPool"]
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
            if got != refused or time.monotonic() + delay > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError(f"CreateUserPool still refused {budget_s}s after the key policy grant")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateUserPool refuses a customer managed key whose key policy does not let Cognito use it and
    creates no pool; once the key policy grants Cognito, the identical request creates the pool.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/data-protection.html
    """
    idp, kms = ctx.client("cognito-idp"), ctx.client("kms")
    key_arn = _create_key(ctx, kms, _key_policy(ctx.account, cognito=False))
    name = ctx.unique_name("sim2real-xsvc-cmk-denied-")
    request = {
        "PoolName": name, "UserPoolTags": {"sim2real": CHECK},
        "KeyConfiguration": {"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_arn},
    }

    got = _refused_create(ctx, idp, **request)
    masked = (got[0], (got[1] or "").replace(key_arn, "<key-arn>"))
    assert masked == ("InvalidParameterException", (
        "Cognito is not authorized to perform: kms:DescribeKey on KMS Key <key-arn> because the "
        "resource does not exist in this Region, no resource-based policies allow access, or a "
        "resource-based policy explicitly denies access")), (
        f"CreateUserPool with a key Cognito may not use answered {masked!r}"
    )
    assert name not in _pool_names(idp), f"the refused CreateUserPool left a pool named {name!r}"

    kms.put_key_policy(KeyId=key_arn, PolicyName="default",
                       Policy=_key_policy(ctx.account, cognito=True))
    pool = _create_after_grant(idp, request, refused=got)
    ctx.on_cleanup(lambda pid=pool["Id"]: _delete_pool(idp, pid))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool["Id"]), (
        f"CreateUserPool returned an Id of length {len(pool['Id'])} not shaped <region>_<suffix>"
    )
    reported = idp.describe_user_pool(UserPoolId=pool["Id"])["UserPool"]
    assert (reported["Name"], reported.get("KeyConfiguration")) == (
        name, {"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_arn}), (
        f"after the key policy grant the pool reads back {reported['Name']!r} with "
        f"{reported.get('KeyConfiguration')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
