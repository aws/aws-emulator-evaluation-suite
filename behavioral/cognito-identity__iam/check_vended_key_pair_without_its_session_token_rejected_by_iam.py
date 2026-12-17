"""vended-key-pair-without-its-session-token-rejected-by-iam."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vended-key-pair-without-its-session-token-rejected-by-iam"
GROUP = "vended-credentials"
SERVICES = ["cognito-identity", "iam"]


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _until_accepted(fn, *transient: str, tries: int = 10):
    """Call ``fn`` until it stops raising a ``transient`` code (a role, policy or new session
    still propagating)."""
    for attempt in range(tries):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in transient or attempt == tries - 1:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetCredentialsForIdentity answers the identity id with AccessKeyId, SecretKey, SessionToken
    and Expiration; IAM accepts the three together and refuses the key pair sent without its
    session token, so the credentials are temporary ones bound to that token.

    Reference: https://docs.aws.amazon.com/cognitoidentity/latest/APIReference/API_GetCredentialsForIdentity.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")

    developer = f"signin.{ctx.unique_name('sim2real.triple.')}"
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_triple_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=developer,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(
        _teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}", pool_id), (
        f"the identity pool id has an unexpected form: {pool_id!r}"
    )

    role_name = ctx.unique_name("sim2real-xsvc-triple-")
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
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole answered an ARN of unexpected form: {role_arn!r}"
    )
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="read-itself",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "iam:GetRole", "Resource": role_arn}],
        }),
    )
    ci.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={"authenticated": role_arn})

    minted = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={developer: ctx.unique_name("member-")}
    )
    identity_id = minted["IdentityId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}", identity_id), (
        f"the developer identity id has an unexpected form: {identity_id!r}"
    )
    login = {"cognito-identity.amazonaws.com": minted["Token"]}
    asked_at = datetime.datetime.now(datetime.timezone.utc)
    answer = _until_accepted(
        lambda: ci.get_credentials_for_identity(IdentityId=identity_id, Logins=login),
        "InvalidIdentityPoolConfigurationException",
    )
    assert answer["IdentityId"] == identity_id, (
        f"the credentials name identity {answer['IdentityId']!r}, not the one requested"
    )
    creds = answer["Credentials"]
    assert sorted(creds) == ["AccessKeyId", "Expiration", "SecretKey", "SessionToken"], (
        f"the Credentials members are {sorted(creds)!r}"
    )
    assert re.fullmatch(r"[A-Z0-9]{16,128}", creds["AccessKeyId"]), (
        f"the access key id has an unexpected shape ({len(creds['AccessKeyId'])} characters)"
    )
    assert re.fullmatch(r"[A-Za-z0-9/+]{40}", creds["SecretKey"]), (
        f"the secret key is not 40 base64 characters ({len(creds['SecretKey'])} characters)"
    )
    assert re.fullmatch(r"[A-Za-z0-9/+=]{100,}", creds["SessionToken"]), (
        f"the session token is not a base64 string of 100 or more characters ({len(creds['SessionToken'])} characters)"
    )
    assert isinstance(creds["Expiration"], datetime.datetime), (
        f"Expiration parsed as {type(creds['Expiration']).__name__}, not a timestamp"
    )
    lifetime = creds["Expiration"] - asked_at
    assert datetime.timedelta(minutes=55) <= lifetime <= datetime.timedelta(minutes=65), (
        f"the temporary credentials expire {lifetime} after they were requested, not about one hour"
    )

    whole = {
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretKey"],
        "aws_session_token": creds["SessionToken"],
    }
    iam_whole = ctx.client("iam", creds=whole)
    read = _until_accepted(
        lambda: iam_whole.get_role(RoleName=role_name), "AccessDenied", "InvalidClientTokenId"
    )["Role"]
    assert read["Arn"] == role_arn, f"GetRole with the full credentials read {read['Arn']!r}"

    # The same key and secret, with the session token left out.
    iam_pair = ctx.client(
        "iam",
        creds={"aws_access_key_id": creds["AccessKeyId"], "aws_secret_access_key": creds["SecretKey"]},
    )
    refused = _refusal(lambda: iam_pair.get_role(RoleName=role_name))
    assert refused == ("InvalidClientTokenId", "The security token included in the request is invalid."), (
        f"GetRole signed with the key pair alone was answered {refused!r}"
    )

    # The token restored, the identical request is served again.
    again = iam_whole.get_role(RoleName=role_name)["Role"]
    assert again["RoleName"] == role_name, f"GetRole with the token restored read {again['RoleName']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
