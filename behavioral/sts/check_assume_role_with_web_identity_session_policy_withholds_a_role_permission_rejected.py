"""assume-role-with-web-identity-session-policy-withholds-a-role-permission-rejected."""
from __future__ import annotations

import json
import time

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-role-with-web-identity-session-policy-withholds-a-role-permission-rejected"
GROUP = "web-identity-federation"
SERVICES = ["sts"]

_ISSUER = "cognito-identity.amazonaws.com"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _retry_denied(fn):
    """``fn()``, retried only on AccessDenied while a new role or its policy propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _keys(resp: dict) -> dict:
    creds = resp["Credentials"]
    return {
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    }


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An inline session policy passed to AssumeRoleWithWebIdentity withholds a permission the role
    grants: that session is denied iam:GetRole, while a session without the policy is served.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html#policies_session
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    sts_anon = ctx.client("sts", config=Config(signature_version=UNSIGNED))

    provider = ctx.unique_name("sim2real-scope-dev-")
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_scope_pool_").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: ci.delete_identity_pool(IdentityPoolId=p),
                             "ResourceNotFoundException"))

    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": _ISSUER},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {"StringEquals": {f"{_ISSUER}:aud": pool_id}},
        }],
    })
    role_name = ctx.unique_name("sim2real-scope-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=trust,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    policy_name = "read-own-role"
    iam.put_role_policy(RoleName=role_name, PolicyName=policy_name, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Action": ["iam:GetRole", "iam:ListRoleTags"], "Resource": role_arn,
        }],
    }))
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName=policy_name),
        "NoSuchEntity"))

    token = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: ctx.unique_name("user-")},
    )["Token"]

    # Positive control: a session with no session policy reads the role through its role policy.
    full = _retry_denied(lambda: sts_anon.assume_role_with_web_identity(
        RoleArn=role_arn, RoleSessionName=ctx.unique_name("full-")[:64], WebIdentityToken=token))
    full_iam = ctx.client("iam", creds=_keys(full))
    read = _retry_denied(lambda: full_iam.get_role(RoleName=role_name))
    assert read["Role"]["Arn"] == role_arn, (
        f"the unscoped session should read its role back, got {read['Role']['Arn']!r}"
    )

    # Break one thing: the session policy keeps ListRoleTags and leaves GetRole out.
    session = ctx.unique_name("scoped-")[:64]
    scoped = sts_anon.assume_role_with_web_identity(
        RoleArn=role_arn, RoleSessionName=session, WebIdentityToken=token,
        Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "iam:ListRoleTags", "Resource": role_arn}],
        }),
    )
    scoped_arn = scoped["AssumedRoleUser"]["Arn"]
    scoped_iam = ctx.client("iam", creds=_keys(scoped))

    tags_read = scoped_iam.list_role_tags(RoleName=role_name)["Tags"]
    assert {"Key": "sim2real", "Value": CHECK} in tags_read, (
        f"the scoped session should still list the role's tags, got {tags_read!r}"
    )

    code, message = _refusal(lambda: scoped_iam.get_role(RoleName=role_name))
    # The session ARN and role name are per run, and a pointer to the authorization details,
    # keyed by a per-request id, may follow the decision; only the stable wording is compared.
    decision = (message or "").partition(". Go to https://")[0]
    shape = decision.replace(scoped_arn, "<session>").replace(role_name, "<role>")
    expected = (
        "AccessDenied",
        "User: <session> is not authorized to perform: iam:GetRole on resource: role <role> "
        "because no session policy allows the iam:GetRole action",
    )
    assert (code, shape) == expected, (
        f"the scoped session's GetRole should be refused as {expected!r}, got {(code, message)!r}"
    )

    # The unscoped session, holding the same role, is still served the same read.
    again = full_iam.get_role(RoleName=role_name)
    assert again["Role"]["Arn"] == role_arn, (
        f"the unscoped session should still read its role, got {again['Role']['Arn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
