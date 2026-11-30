"""user-pool-reports-its-customer-managed-key-beside-the-aws-owned-default."""
from __future__ import annotations

import json
import re
import time
import uuid


from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-pool-reports-its-customer-managed-key-beside-the-aws-owned-default"
GROUP = "encryption-at-rest"
SERVICES = ["cognito-idp", "kms"]


def _key_policy(account: str) -> str:
    """Account administration, plus the Cognito and Identity Store use the guide requires."""
    statements = [{
        "Sid": "AccountAdministers", "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "kms:*", "Resource": "*",
    }, {
        "Sid": "CognitoUsesKey", "Effect": "Allow",
        "Principal": {"Service": ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]},
        "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                   "kms:GenerateDataKeyWithoutPlainText", "kms:DescribeKey"],
        "Resource": "*",
        "Condition": {"StringEquals": {"aws:SourceAccount": account}},
    }]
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


def _assert_pool_id(ctx, pool_id: str) -> None:
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"CreateUserPool returned an Id of length {len(pool_id)} not shaped <region>_<suffix>"
    )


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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A pool created without a key reports KeyConfiguration KeyType AWS_OWNED_KEY and no key ARN; one
    created with a customer managed key reports that key's ARN and stores and signs in its users.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/data-protection.html
    """
    idp, kms = ctx.client("cognito-idp"), ctx.client("kms")
    key_arn = _create_key(ctx, kms, _key_policy(ctx.account))

    plain = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-owned-key-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda: _delete_pool(idp, plain))
    _assert_pool_id(ctx, plain)
    plain_desc = idp.describe_user_pool(UserPoolId=plain)["UserPool"]
    assert plain_desc.get("KeyConfiguration") == {"KeyType": "AWS_OWNED_KEY"}, (
        f"a pool created without a key reports KeyConfiguration "
        f"{plain_desc.get('KeyConfiguration')!r}"
    )

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-cmk-"), UserPoolTags={"sim2real": CHECK},
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_arn},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda: _delete_pool(idp, pool))
    _assert_pool_id(ctx, pool)
    reported = idp.describe_user_pool(UserPoolId=pool)["UserPool"].get("KeyConfiguration")
    assert reported == {"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_arn}, (
        f"DescribeUserPool reported KeyConfiguration {reported!r} for the customer-managed pool"
    )
    key = kms.describe_key(KeyId=reported["KmsKeyArn"])["KeyMetadata"]
    assert (key["Arn"], key["KeyState"], key["KeyUsage"]) == (key_arn, "Enabled", "ENCRYPT_DECRYPT"), (
        f"the reported key resolves to {key['Arn']!r} in state {key['KeyState']!r}, "
        f"usage {key['KeyUsage']!r}"
    )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool, ClientName="sim2real-app", ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH",
                                                                    "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[a-z0-9]{1,128}", client_id), (
        f"CreateUserPoolClient returned a ClientId of length {len(client_id)} that is not "
        f"lowercase alphanumeric"
    )
    username = "member-" + uuid.uuid4().hex[:12]
    password = "Pw-" + uuid.uuid4().hex + "aA1!"
    idp.admin_create_user(UserPoolId=pool, Username=username, MessageAction="SUPPRESS",
                          UserAttributes=[{"Name": "name", "Value": "Test User"}])
    idp.admin_set_user_password(UserPoolId=pool, Username=username, Password=password,
                                Permanent=True)
    tokens = idp.admin_initiate_auth(
        UserPoolId=pool, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    me = idp.get_user(AccessToken=tokens["AccessToken"])
    stored = {a["Name"]: a["Value"] for a in me["UserAttributes"]}
    assert (me["Username"], stored.get("name")) == (username, "Test User"), (
        f"GetUser on the customer-managed pool returned {me['Username']!r} with name "
        f"{stored.get('name')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
