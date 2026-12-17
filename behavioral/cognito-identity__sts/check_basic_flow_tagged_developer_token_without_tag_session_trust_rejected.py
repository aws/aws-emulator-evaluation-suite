"""basic-flow-tagged-developer-token-without-tag-session-trust-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "basic-flow-tagged-developer-token-without-tag-session-trust-rejected"
GROUP = "session-tags"
SERVICES = ["cognito-identity", "sts"]

_FED = "cognito-identity.amazonaws.com"
_LABEL = "cognito-identity__sts"

# IAM may append a per-request pointer to its authorization details; only that trailer is cut.
_DETAILS = re.compile(
    r"\. Go to https://\S+ for complete details, or call the GetRequestAuthorizationDetails "
    r"API with the following authorization id: [0-9a-z]+$"
)
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _region_id(ctx, value: str, what: str) -> str:
    """``value``, asserted to be the Region-prefixed UUID Cognito gives pools and identities."""
    assert re.fullmatch(re.escape(ctx.region) + ":" + _UUID, value), (
        f"{what} is not a Region-prefixed UUID: {value!r}"
    )
    return value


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


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises, naming its result."""
    try:
        got = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], _DETAILS.sub("", error.get("Message", ""))
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _eventually(fn, waiting_on: tuple[str, ...]):
    """``fn()``, retried up to 10 times with backoff while a role or its trust propagates."""
    pause = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in waiting_on or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _trust(pool_id: str, *actions: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": _FED},
            "Action": list(actions),
            "Condition": {
                "StringEquals": {f"{_FED}:aud": pool_id},
                "ForAnyValue:StringLike": {f"{_FED}:amr": "authenticated"},
            },
        }],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """STS refuses a basic-flow developer token that carries PrincipalTags with AccessDenied
    at a role whose trust lacks sts:TagSession, while an untagged token passes that role and the
    tagged one passes a twin role whose trust adds sts:TagSession.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/attributes-for-access-control.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    provider = f"accounts.{ctx.unique_name('sim2real-xsvc-tagsess')}"
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_tagsess").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=provider,
        IdentityPoolTags={"sim2real": _LABEL},
    )["IdentityPoolId"]
    _region_id(ctx, pool_id, "CreateIdentityPool's pool id")
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-xsvc-notag-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_trust(pool_id, "sts:AssumeRoleWithWebIdentity"),
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    twin = ctx.unique_name("sim2real-xsvc-withtag-")
    twin_arn = iam.create_role(
        RoleName=twin,
        AssumeRolePolicyDocument=_trust(pool_id, "sts:AssumeRoleWithWebIdentity", "sts:TagSession"),
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=twin), "NoSuchEntity"))

    plain = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: ctx.unique_name("plain-")})
    tagged = ci.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={provider: ctx.unique_name("tagged-")},
        PrincipalTags={"tier": "gold"})
    _region_id(ctx, plain["IdentityId"], "the untagged login's identity id")
    _region_id(ctx, tagged["IdentityId"], "the tagged login's identity id")
    assert plain["IdentityId"] != tagged["IdentityId"], (
        "two developer users were given one identity"
    )

    def assume(arn: str, token: str, session: str):
        return sts.assume_role_with_web_identity(
            RoleArn=arn, RoleSessionName=session, WebIdentityToken=token)

    control = _eventually(lambda: assume(role_arn, plain["Token"], "plain"), ("AccessDenied",))
    assert control["SubjectFromWebIdentityToken"] == plain["IdentityId"], (
        f"STS saw subject {control['SubjectFromWebIdentityToken']!r} for the untagged token"
    )

    accepted = _eventually(lambda: assume(twin_arn, tagged["Token"], "tagged"),
                           ("AccessDenied",))
    assert accepted["SubjectFromWebIdentityToken"] == tagged["IdentityId"], (
        f"STS saw subject {accepted['SubjectFromWebIdentityToken']!r} for the tagged token"
    )
    assert accepted["AssumedRoleUser"]["Arn"].endswith(f":assumed-role/{twin}/tagged"), (
        f"the tagged session is {accepted['AssumedRoleUser']['Arn']!r}"
    )

    denied = _refused(lambda: assume(role_arn, tagged["Token"], "tagged"))
    assert denied == ("AccessDenied", "Not authorized to perform sts:AssumeRoleWithWebIdentity"), (
        f"a tagged token at a role without sts:TagSession answered {denied!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
