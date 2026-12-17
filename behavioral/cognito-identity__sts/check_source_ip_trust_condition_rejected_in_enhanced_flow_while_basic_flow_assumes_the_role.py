"""source-ip-trust-condition-rejected-in-enhanced-flow-while-basic-flow-assumes-the-role."""
from __future__ import annotations

import json
import re
import time

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "source-ip-trust-condition-rejected-in-enhanced-flow-while-basic-flow-assumes-the-role"
GROUP = "role-trust"
SERVICES = ["cognito-identity", "sts"]

_IDP = "cognito-identity.amazonaws.com"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_NO_TRUST = (
    "InvalidIdentityPoolConfigurationException",
    "Invalid identity pool configuration. Check assigned IAM roles for this pool.",
)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _settled(fn, waiting_on: tuple[str, ...]):
    """``fn()`` retried up to 10 times while a new role's trust still answers ``waiting_on``."""
    pause = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in waiting_on or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("retry loop ended without a result")


def _session(ctx, access: str, secret: str, token: str):
    return ctx.client("sts", creds={
        "aws_access_key_id": access, "aws_secret_access_key": secret, "aws_session_token": token,
    })


def _pool_with_role(ctx, ci, iam, label: str, source_cidrs):
    """A developer-provider pool whose authenticated role trusts it, optionally only from ``source_cidrs``."""
    provider = f"login.{ctx.unique_name('sim2real-srcip')}"
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name(f"sim2real_xsvc_{label}").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}:{_UUID}", pool_id), (
        f"the {label} identity pool was created with id {pool_id!r}"
    )
    condition = {
        "StringEquals": {f"{_IDP}:aud": pool_id},
        "ForAnyValue:StringLike": {f"{_IDP}:amr": "authenticated"},
    }
    if source_cidrs:
        condition["IpAddress"] = {"aws:SourceIp": list(source_cidrs)}
    role = ctx.unique_name(f"sim2real-xsvc-{label}-")
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Federated": _IDP},
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": condition,
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[a-z-]+:iam::{ctx.account}:role/{re.escape(role)}", arn), (
        f"the {label} role was created with ARN {arn!r}"
    )
    ci.set_identity_pool_roles(IdentityPoolId=pool_id, Roles={"authenticated": arn})
    minted = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: ctx.unique_name("member-")})
    assert re.fullmatch(rf"{re.escape(ctx.region)}:{_UUID}", minted["IdentityId"]), (
        f"the {label} pool minted identity {minted['IdentityId']!r}"
    )
    assert isinstance(minted["Token"], str) and minted["Token"], (
        f"the {label} pool minted token {minted['Token']!r}"
    )
    return {"role": role, "arn": arn, "identity": minted["IdentityId"], "token": minted["Token"]}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role trusting only the caller's source IP is assumed in the basic flow, where the caller
    sends AssumeRoleWithWebIdentity, but refused in the enhanced flow, where Cognito sends it.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/iam-roles.html
    """
    ci = ctx.client("cognito-identity")
    ci_public = ctx.client("cognito-identity", config=Config(signature_version=UNSIGNED))
    sts_public = ctx.client("sts", config=Config(signature_version=UNSIGNED))
    iam = ctx.client("iam")
    cidrs = ctx.ingress_cidrs()
    assert cidrs, f"the runner's egress CIDRs are {cidrs!r}"

    open_twin = _pool_with_role(ctx, ci, iam, "anyip", None)
    pinned = _pool_with_role(ctx, ci, iam, "ownip", cidrs)
    partition = pinned["arn"].split(":")[1]

    vended = _settled(
        lambda: ci_public.get_credentials_for_identity(
            IdentityId=open_twin["identity"], Logins={_IDP: open_twin["token"]}),
        ("InvalidIdentityPoolConfigurationException",),
    )["Credentials"]
    twin_arn = _settled(
        _session(ctx, vended["AccessKeyId"], vended["SecretKey"], vended["SessionToken"])
        .get_caller_identity, ("InvalidClientTokenId",))["Arn"]
    assert twin_arn.startswith(f"arn:{partition}:sts::{ctx.account}:assumed-role/{open_twin['role']}/"), (
        f"the twin without a source IP condition vended a session signing as {twin_arn!r}"
    )

    session_name = "basic-flow-caller"
    basic = _settled(
        lambda: sts_public.assume_role_with_web_identity(
            RoleArn=pinned["arn"], RoleSessionName=session_name, WebIdentityToken=pinned["token"]),
        ("AccessDenied", "InvalidIdentityToken"),
    )
    expected_basic = f"arn:{partition}:sts::{ctx.account}:assumed-role/{pinned['role']}/{session_name}"
    assert basic["AssumedRoleUser"]["Arn"] == expected_basic, (
        f"the basic flow from the caller's own address assumed {basic['AssumedRoleUser']['Arn']!r}"
    )
    assert basic["SubjectFromWebIdentityToken"] == pinned["identity"], (
        "the basic-flow session names a subject other than the pool identity"
    )

    refused = _refusal(lambda: ci_public.get_credentials_for_identity(
        IdentityId=pinned["identity"], Logins={_IDP: pinned["token"]}))
    assert refused == _NO_TRUST, (
        f"the enhanced flow against the source-IP-pinned role answered {refused!r}"
    )
    caller = _session(ctx, basic["Credentials"]["AccessKeyId"],
                      basic["Credentials"]["SecretAccessKey"],
                      basic["Credentials"]["SessionToken"]).get_caller_identity()
    assert caller["Arn"] == expected_basic, (
        f"after the enhanced-flow refusal the basic session signs as {caller['Arn']!r}"
    )

    again = sts_public.assume_role_with_web_identity(
        RoleArn=pinned["arn"], RoleSessionName=session_name, WebIdentityToken=pinned["token"])
    assert again["AssumedRoleUser"]["Arn"] == expected_basic, (
        f"a repeat basic-flow request assumed {again['AssumedRoleUser']['Arn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
