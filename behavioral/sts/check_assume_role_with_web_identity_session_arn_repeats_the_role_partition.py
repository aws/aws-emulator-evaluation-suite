"""assume-role-with-web-identity-session-arn-repeats-the-role-partition."""
from __future__ import annotations

import json
import time

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-role-with-web-identity-session-arn-repeats-the-role-partition"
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


def _retry_denied(fn):
    """``fn()``, retried only on AccessDenied while a role or its policy propagates."""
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


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The web identity session's ARN repeats the partition and account of the role it names, and
    its vended keys act as that session against STS and read the role back through IAM.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    sts_anon = ctx.client("sts", config=Config(signature_version=UNSIGNED))

    provider = ctx.unique_name("sim2real-part-dev-")
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_part_pool_").replace("-", "_"),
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
    role_name = ctx.unique_name("sim2real-part-role-")[:64]
    role = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=trust,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    partition = role["Arn"].split(":")[1]

    policy_name = "read-own-role"
    iam.put_role_policy(RoleName=role_name, PolicyName=policy_name, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "iam:GetRole", "Resource": role["Arn"]}],
    }))
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName=policy_name),
        "NoSuchEntity"))

    token = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: ctx.unique_name("user-")},
    )["Token"]
    session = ctx.unique_name("part-")[:64]
    resp = _retry_denied(lambda: sts_anon.assume_role_with_web_identity(
        RoleArn=role["Arn"], RoleSessionName=session, WebIdentityToken=token))

    expected_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/{session}"
    assert resp["AssumedRoleUser"]["Arn"] == expected_arn, (
        f"the session ARN should sit in the role's partition {partition!r} as "
        f"assumed-role/<role>/{session}, got {resp['AssumedRoleUser']['Arn']!r}"
    )

    creds = resp["Credentials"]
    keys = {
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    }
    who = ctx.client("sts", creds=keys).get_caller_identity()
    assert who["Arn"] == expected_arn, (
        f"the vended keys should act as the session in partition {partition!r}, got {who['Arn']!r}"
    )

    # The keys are accepted by IAM in the same partition and the role policy governs them there.
    read = _retry_denied(lambda: ctx.client("iam", creds=keys).get_role(RoleName=role_name))
    assert read["Role"]["Arn"] == role["Arn"], (
        f"the session should read its own role {role_name!r} back with the same ARN, "
        f"got {read['Role']['Arn']!r}"
    )
    assert read["Role"]["RoleId"] == role["RoleId"], (
        f"the role read through the session should carry the RoleId CreateRole returned, "
        f"got {read['Role']['RoleId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
