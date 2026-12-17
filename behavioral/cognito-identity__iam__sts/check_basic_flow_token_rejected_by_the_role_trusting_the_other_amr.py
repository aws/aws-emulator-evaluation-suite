"""basic-flow-token-rejected-by-the-role-trusting-the-other-amr."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "basic-flow-token-rejected-by-the-role-trusting-the-other-amr"
GROUP = "cross-service"
SERVICES = ["cognito-identity", "iam", "sts"]

_FEDERATED = "cognito-identity.amazonaws.com"
_SESSION = "basic-flow-amr"
_REFUSAL = ("AccessDenied", "Not authorized to perform sts:AssumeRoleWithWebIdentity")


def _trust_document(pool_id: str, amr: str) -> str:
    """A web-identity trust admitting tokens of one identity pool that carry one amr value."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": _FEDERATED},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {f"{_FEDERATED}:aud": pool_id},
                "ForAnyValue:StringLike": {f"{_FEDERATED}:amr": amr},
            },
        }],
    })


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _amr(token: str) -> list:
    """The amr claim of an OpenID token, read from its payload segment."""
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["amr"]


def _redeem(sts, role_arn: str, token: str, phase: str) -> dict:
    """AssumeRoleWithWebIdentity, retrying only AccessDenied while a new role's trust propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            return sts.assume_role_with_web_identity(
                RoleArn=role_arn, RoleSessionName=_SESSION, WebIdentityToken=token
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            if attempt == 9:
                raise AssertionError(
                    f"[{phase}] STS still refused the token after 10 attempts: "
                    f"{exc.response['Error']!r}"
                ) from exc
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError("unreachable")


def _session_role(ctx, assumed: dict) -> str:
    """The role name an independent GetCallerIdentity, signed by the session, resolves to."""
    creds = assumed["Credentials"]
    arn = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    }).get_caller_identity()["Arn"]
    return arn.split(":assumed-role/", 1)[-1].split("/", 1)[0]


def _make_role(ctx, iam, pool_id: str, amr: str) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=_trust_document(pool_id, amr),
        Tags=[{"Key": "sim2real", "Value": "basic-flow-amr"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return name, arn


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """STS redeems a basic-flow token only for a role whose IAM trust names the token's amr:
    a guest token is refused by the authenticated-only twin and a developer-authenticated token
    by the guest-only twin, while each token is accepted by the role trusting its own amr.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/iam-roles.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    provider = "login.example.com"

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_"),
        AllowUnauthenticatedIdentities=True,
        AllowClassicFlow=True,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": "basic-flow-amr"},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(
        lambda: ci.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException"
    ))

    guest_name, guest_arn = _make_role(ctx, iam, pool_id, "unauthenticated")
    member_name, member_arn = _make_role(ctx, iam, pool_id, "authenticated")

    guest_id = ci.get_id(IdentityPoolId=pool_id, AccountId=ctx.account)["IdentityId"]
    guest_minted = ci.get_open_id_token(IdentityId=guest_id)
    assert guest_minted["IdentityId"] == guest_id, (
        "GetOpenIdToken answered for another identity than the guest it was given"
    )
    guest_token = guest_minted["Token"]
    assert _amr(guest_token) == ["unauthenticated"], f"guest token amr is {_amr(guest_token)!r}"

    member_minted = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: ctx.unique_name("user-")}
    )
    member_token = member_minted["Token"]
    member_amr = _amr(member_token)
    assert "authenticated" in member_amr and "unauthenticated" not in member_amr, (
        f"developer-authenticated token amr is {member_amr!r}"
    )

    # Controls: each token is redeemed by the role trusting its own amr.
    guest = _redeem(sts, guest_arn, guest_token, "guest token, guest role")
    assert guest["SubjectFromWebIdentityToken"] == guest_id, (
        "STS read another subject from the guest token than its identity id"
    )
    assert guest["Audience"] == pool_id, f"STS read audience {guest['Audience']!r} from the token"
    assert _session_role(ctx, guest) == guest_name, (
        "the guest session does not resolve to the guest-trusting role"
    )
    member = _redeem(sts, member_arn, member_token, "authenticated token, authenticated role")
    assert member["SubjectFromWebIdentityToken"] == member_minted["IdentityId"], (
        "STS read another subject from the authenticated token than its identity id"
    )
    assert _session_role(ctx, member) == member_name, (
        "the authenticated session does not resolve to the authenticated-trusting role"
    )

    # Each token against the twin whose trust names the other amr is refused.
    crossed_guest = _refusal(lambda: sts.assume_role_with_web_identity(
        RoleArn=member_arn, RoleSessionName=_SESSION, WebIdentityToken=guest_token
    ))
    assert crossed_guest == _REFUSAL, (
        f"a guest token against an authenticated-only trust gave {crossed_guest!r}"
    )
    crossed_member = _refusal(lambda: sts.assume_role_with_web_identity(
        RoleArn=guest_arn, RoleSessionName=_SESSION, WebIdentityToken=member_token
    ))
    assert crossed_member == _REFUSAL, (
        f"an authenticated token against a guest-only trust gave {crossed_member!r}"
    )

    # The refusals left both trusts as written: IAM still reads one amr per role.
    for name, amr in ((guest_name, "unauthenticated"), (member_name, "authenticated")):
        trust = iam.get_role(RoleName=name)["Role"]["AssumeRolePolicyDocument"]
        stored = trust["Statement"][0]["Condition"]["ForAnyValue:StringLike"][f"{_FEDERATED}:amr"]
        assert stored == amr, f"a role's stored amr reads {stored!r}, expected {amr!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
