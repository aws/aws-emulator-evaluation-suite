"""deleted-pool-mints-nothing-new-yet-an-earlier-token-still-assumes-its-role."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-pool-mints-nothing-new-yet-an-earlier-token-still-assumes-its-role"
GROUP = "pool-deletion"
SERVICES = ["cognito-identity", "iam", "sts"]

_PRINCIPAL = "cognito-identity.amazonaws.com"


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
    """The ``(code, message)`` ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _assume(sts, role_arn: str, session: str, token: str) -> dict:
    """AssumeRoleWithWebIdentity, retried at most 10 times while a new role's trust propagates."""
    pause = 1.0
    for attempt in range(10):
        try:
            return sts.assume_role_with_web_identity(
                RoleArn=role_arn, RoleSessionName=session, WebIdentityToken=token
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _caller_arn(ctx, assumed: dict) -> str:
    """The ARN an independent GetCallerIdentity, signed by the assumed session, resolves to."""
    c = assumed["Credentials"]
    return ctx.client("sts", creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    }).get_caller_identity()["Arn"]


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A deleted identity pool is gone for good: it serves no new identity, token or credentials
    and its identity reads not found, while an OpenID token it signed before the delete still
    redeems at STS for the role whose trust names the old pool id.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/identity-pools.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    id_form = rf"{re.escape(ctx.region)}:[0-9a-f-]{{36}}"

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_gone_"),
        AllowUnauthenticatedIdentities=True,
        AllowClassicFlow=True,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(
        _teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(id_form, pool_id), f"CreateIdentityPool returned an id of unexpected form: {pool_id!r}"

    role_name = ctx.unique_name("sim2real-xsvc-gone-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Federated": _PRINCIPAL},
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {f"{_PRINCIPAL}:aud": pool_id},
                    "ForAnyValue:StringLike": {f"{_PRINCIPAL}:amr": "unauthenticated"},
                },
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    found = re.fullmatch(rf"arn:([^:]+):iam::{ctx.account}:role/{re.escape(role_name)}", role_arn)
    assert found, f"CreateRole returned an ARN of unexpected form: {role_arn!r}"

    identity_id = ci.get_id(IdentityPoolId=pool_id)["IdentityId"]
    assert re.fullmatch(id_form, identity_id), f"GetId returned an id of unexpected form: {identity_id!r}"
    token = ci.get_open_id_token(IdentityId=identity_id)["Token"]

    # Positive control: while the pool exists its token assumes the role.
    before = _assume(sts, role_arn, "before-delete", token)
    assert before["SubjectFromWebIdentityToken"] == identity_id and before["Audience"] == pool_id, (
        f"STS read the token as subject {before['SubjectFromWebIdentityToken']!r}, audience {before['Audience']!r}"
    )

    ci.delete_identity_pool(IdentityPoolId=pool_id)
    gone = ("ResourceNotFoundException", f"IdentityPool '{pool_id}' not found.")
    for label, call in (
        ("DescribeIdentityPool", lambda: ci.describe_identity_pool(IdentityPoolId=pool_id)),
        ("DescribeIdentity", lambda: ci.describe_identity(IdentityId=identity_id)),
        ("GetId", lambda: ci.get_id(IdentityPoolId=pool_id)),
        ("GetOpenIdToken", lambda: ci.get_open_id_token(IdentityId=identity_id)),
        ("GetCredentialsForIdentity", lambda: ci.get_credentials_for_identity(IdentityId=identity_id)),
    ):
        got = _refusal(call)
        assert got == gone, f"{label} after the pool was deleted was answered {got!r}"

    # The token signed before the delete is still a valid web identity for the role's trust.
    after = sts.assume_role_with_web_identity(
        RoleArn=role_arn, RoleSessionName="after-delete", WebIdentityToken=token
    )
    assert after["SubjectFromWebIdentityToken"] == identity_id and after["Audience"] == pool_id, (
        f"STS read the old token as subject {after['SubjectFromWebIdentityToken']!r}, audience {after['Audience']!r}"
    )
    caller = _caller_arn(ctx, after)
    expected = f"arn:{found.group(1)}:sts::{ctx.account}:assumed-role/{role_name}/after-delete"
    assert caller == expected, f"the session from the old token signs as {caller!r}, not {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
