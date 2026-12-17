"""vended-session-is-refused-pool-deletion-and-a-developer-delete-erases-identities."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vended-session-is-refused-pool-deletion-and-a-developer-delete-erases-identities"
GROUP = "pool-deletion"
SERVICES = ["cognito-identity", "iam"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _code_and_message(fn) -> tuple[str, str]:
    """The refusal ``fn`` raises as ``(code, message)``; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was not refused; it returned {result!r}")


def _retire_role(iam, name: str) -> None:
    for inline in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=inline)
    iam.delete_role(RoleName=name)


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """Credentials an identity pool vends cannot delete that pool even when their role allows it,
    so its identities survive; the developer's own delete then erases the pool's identities and
    developer-user mappings for good.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/identity-pools.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/iam-roles.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    provider = f"login.{ctx.unique_name('sim2real.erase.')}"

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_erase_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(
        _teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}", pool_id), (
        f"CreateIdentityPool returned an id of unexpected form: {pool_id!r}"
    )

    role_name = ctx.unique_name("sim2real-xsvc-erase-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Federated": "cognito-identity.amazonaws.com"},
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {"cognito-identity.amazonaws.com:aud": pool_id},
                    "ForAnyValue:StringLike": {"cognito-identity.amazonaws.com:amr": "authenticated"},
                },
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _retire_role(iam, role_name), "NoSuchEntity"))
    found = re.fullmatch(rf"arn:([^:]+):iam::{ctx.account}:role/{re.escape(role_name)}", role_arn)
    assert found, f"CreateRole returned an ARN of unexpected form: {role_arn!r}"
    pool_arn = f"arn:{found.group(1)}:cognito-identity:{ctx.region}:{ctx.account}:identitypool/{pool_id}"
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="manage-own-pool",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "iam:GetRole", "Resource": role_arn},
                {
                    "Effect": "Allow",
                    "Action": ["cognito-identity:DeleteIdentityPool", "cognito-identity:DescribeIdentityPool"],
                    "Resource": pool_arn,
                },
            ],
        }),
    )
    ci.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={"authenticated": role_arn})

    user = ctx.unique_name("member-")
    minted = ci.get_open_id_token_for_developer_identity(IdentityPoolId=pool_id, Logins={provider: user})
    identity_id = minted["IdentityId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}", identity_id), (
        f"the developer identity id has an unexpected form: {identity_id!r}"
    )
    for attempt in range(10):
        try:
            c = ci.get_credentials_for_identity(
                IdentityId=identity_id, Logins={"cognito-identity.amazonaws.com": minted["Token"]}
            )["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidIdentityPoolConfigurationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    vended = {
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretKey"],
        "aws_session_token": c["SessionToken"],
    }

    # Positive control: the role's policy is in force for the vended session.
    iam_as = ctx.client("iam", creds=vended)
    for attempt in range(10):
        try:
            own = iam_as.get_role(RoleName=role_name)["Role"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    assert own["Arn"] == role_arn, f"GetRole with the vended keys read {own['Arn']!r}"

    # The same policy grants DeleteIdentityPool, yet the identity pool refuses its own session.
    ci_as = ctx.client("cognito-identity", creds=vended)
    refused = _code_and_message(lambda: ci_as.delete_identity_pool(IdentityPoolId=pool_id))
    assert refused == ("AccessDeniedException", "These credentials are not valid for accessing this resource"), (
        f"DeleteIdentityPool with the pool's own vended keys was answered {refused!r}"
    )
    kept = ci.describe_identity(IdentityId=identity_id)
    assert kept["IdentityId"] == identity_id, f"DescribeIdentity read {kept['IdentityId']!r}"
    mapped = ci.lookup_developer_identity(IdentityPoolId=pool_id, DeveloperUserIdentifier=user, MaxResults=1)
    assert mapped["IdentityId"] == identity_id, (
        f"the developer user maps to {mapped['IdentityId']!r}, not {identity_id!r}, after the refusal"
    )

    # The developer's delete removes the pool and every identity record it held.
    ci.delete_identity_pool(IdentityPoolId=pool_id)
    gone_pool = _code_and_message(lambda: ci.describe_identity_pool(IdentityPoolId=pool_id))
    assert gone_pool == ("ResourceNotFoundException", f"IdentityPool '{pool_id}' not found."), (
        f"DescribeIdentityPool after the delete was answered {gone_pool!r}"
    )
    gone_identity = _code_and_message(lambda: ci.describe_identity(IdentityId=identity_id))
    assert gone_identity == ("ResourceNotFoundException", f"IdentityPool '{pool_id}' not found."), (
        f"DescribeIdentity after the delete was answered {gone_identity!r}"
    )
    gone_mapping = _code_and_message(
        lambda: ci.lookup_developer_identity(IdentityPoolId=pool_id, DeveloperUserIdentifier=user, MaxResults=1)
    )
    assert gone_mapping == ("ResourceNotFoundException", f"IdentityPool '{pool_id}' not found."), (
        f"LookupDeveloperIdentity after the delete was answered {gone_mapping!r}"
    )
    gone_credentials = _code_and_message(
        lambda: ci.get_credentials_for_identity(
            IdentityId=identity_id, Logins={"cognito-identity.amazonaws.com": minted["Token"]}
        )
    )
    assert gone_credentials == ("ResourceNotFoundException", f"IdentityPool '{pool_id}' not found."), (
        f"GetCredentialsForIdentity after the delete was answered {gone_credentials!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
