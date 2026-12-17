"""developer-token-for-a-pool-outside-the-callers-policy-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "developer-token-for-a-pool-outside-the-callers-policy-denied"
GROUP = "authorization"
SERVICES = ["cognito-identity"]

_ACTION = "cognito-identity:GetOpenIdTokenForDeveloperIdentity"
_GRANT_WAIT_S = 120.0
_HEX_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _shaped(ctx, value: str, what: str) -> None:
    """Pool and identity ids are the Region, a colon and a lowercase UUID."""
    assert re.fullmatch(f"{re.escape(ctx.region)}:{_HEX_UUID}", value), (
        f"{what} {value[:14]!r}... is not <region>:<uuid>"
    )


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until_granted(fn, budget_s: float):
    """Call ``fn`` until IAM stops answering access-denied; a policy change takes a moment."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    for _ in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "AccessDeniedException"):
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    return fn()


def _pool(ctx, cid, label: str, provider: str) -> tuple[str, str]:
    """A developer-provider identity pool and its ARN; registers its delete."""
    pool_id = cid.create_identity_pool(
        IdentityPoolName=ctx.unique_name(f"sim2real_{label}").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    _shaped(ctx, pool_id, "identity pool id")
    ctx.on_cleanup(_teardown(lambda: cid.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))
    return pool_id, f"arn:aws:cognito-identity:{ctx.region}:{ctx.account}:identitypool/{pool_id}"


def _policy(*pool_arns: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": _ACTION, "Resource": list(pool_arns)}]})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """GetOpenIdTokenForDeveloperIdentity is authorized per identity pool: a caller whose policy
    names one pool gets a token there, is denied on another pool, and gets one once granted it.

    Reference: https://docs.aws.amazon.com/cognitoidentity/latest/APIReference/API_GetOpenIdTokenForDeveloperIdentity.html
    """
    cid = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    provider = ctx.unique_name("login.sim2real.authz").lower()
    granted_id, granted_arn = _pool(ctx, cid, "granted", provider)
    other_id, other_arn = _pool(ctx, cid, "other", provider)

    role_name = ctx.unique_name("sim2real-devtoken-caller")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="devtoken", PolicyDocument=_policy(granted_arn))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="devtoken"), "NoSuchEntity"))

    session_name = "devtoken-caller"
    assumed = _until_granted(lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName=session_name, DurationSeconds=900), _GRANT_WAIT_S)["Credentials"]
    caller = ctx.client("cognito-identity", creds={
        "aws_access_key_id": assumed["AccessKeyId"],
        "aws_secret_access_key": assumed["SecretAccessKey"],
        "aws_session_token": assumed["SessionToken"],
    })

    # Positive control: the pool the policy names issues a token to this caller.
    own = _until_granted(lambda: caller.get_open_id_token_for_developer_identity(
        IdentityPoolId=granted_id, Logins={provider: "member-a"}), _GRANT_WAIT_S)
    _shaped(ctx, own["IdentityId"], "granted pool's identity id")
    assert own["Token"].count(".") == 2, "the granted pool returned a token that is not a compact JWS"

    got = _refusal(lambda: caller.get_open_id_token_for_developer_identity(
        IdentityPoolId=other_id, Logins={provider: "member-b"}))
    principal = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{session_name}"
    assert got == ("AccessDeniedException", (
        f"User: {principal} is not authorized to perform: {_ACTION} on resource: {other_arn} "
        f"because no identity-based policy allows the {_ACTION} action")), (
        f"the pool outside the policy answered {got!r}"
    )
    absent = _refusal(lambda: cid.lookup_developer_identity(
        IdentityPoolId=other_id, DeveloperUserIdentifier="member-b", MaxResults=10))
    assert absent == ("NotAuthorizedException", "You do not have access to this identity"), (
        f"after the denial the developer user resolves in the other pool: {absent!r}"
    )

    # Granting the second pool lets the identical call through and registers the user there.
    iam.put_role_policy(RoleName=role_name, PolicyName="devtoken",
                        PolicyDocument=_policy(granted_arn, other_arn))
    later = _until_granted(lambda: caller.get_open_id_token_for_developer_identity(
        IdentityPoolId=other_id, Logins={provider: "member-b"}), _GRANT_WAIT_S)
    _shaped(ctx, later["IdentityId"], "newly granted pool's identity id")
    found = cid.lookup_developer_identity(IdentityPoolId=other_id, DeveloperUserIdentifier="member-b",
                                    MaxResults=10)
    assert found["IdentityId"] == later["IdentityId"], (
        f"lookup resolved {found['IdentityId'][:12]!r}, the granted call returned {later['IdentityId'][:12]!r}"
    )
    assert found["IdentityId"] != own["IdentityId"], "the two pools share one identity"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
