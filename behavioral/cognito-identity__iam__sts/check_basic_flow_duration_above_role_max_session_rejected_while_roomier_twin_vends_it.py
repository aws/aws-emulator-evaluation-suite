"""basic-flow-duration-above-role-max-session-rejected-while-roomier-twin-vends-it."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "basic-flow-duration-above-role-max-session-rejected-while-roomier-twin-vends-it"
GROUP = "cross-service"
SERVICES = ["cognito-identity", "iam", "sts"]

_FEDERATED = "cognito-identity.amazonaws.com"
_SESSION = "basic-flow-duration"
_ONE_HOUR_S = 3600
_TWO_HOURS_S = 7200
_SLACK_S = 300
_REFUSAL = (
    "ValidationError",
    "The requested DurationSeconds exceeds the MaxSessionDuration set for this role.",
)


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


def _redeem(sts, role_arn: str, token: str, seconds: int, phase: str) -> dict:
    """AssumeRoleWithWebIdentity for ``seconds``, retrying only AccessDenied while a trust propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            return sts.assume_role_with_web_identity(
                RoleArn=role_arn, RoleSessionName=_SESSION, WebIdentityToken=token,
                DurationSeconds=seconds,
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


def _lifetime_s(assumed: dict) -> float:
    """Seconds from now until the session's reported Expiration."""
    return (assumed["Credentials"]["Expiration"] - datetime.now(timezone.utc)).total_seconds()


def _make_role(ctx, iam, pool_id: str, max_session_s: int) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Federated": _FEDERATED},
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {f"{_FEDERATED}:aud": pool_id},
                    "ForAnyValue:StringLike": {f"{_FEDERATED}:amr": "unauthenticated"},
                },
            }],
        }),
        MaxSessionDuration=max_session_s,
        Tags=[{"Key": "sim2real", "Value": "basic-flow-duration"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return name, arn


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A basic-flow token's session length is bounded by the IAM role's MaxSessionDuration:
    STS refuses two hours on a one-hour role, grants one hour on it, and grants two hours on a
    twin role whose MaxSessionDuration allows them.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_"),
        AllowUnauthenticatedIdentities=True,
        AllowClassicFlow=True,
        IdentityPoolTags={"sim2real": "basic-flow-duration"},
    )["IdentityPoolId"]
    ctx.on_cleanup(_teardown(
        lambda: ci.delete_identity_pool(IdentityPoolId=pool_id), "ResourceNotFoundException"
    ))
    capped_name, capped_arn = _make_role(ctx, iam, pool_id, _ONE_HOUR_S)
    roomy_name, roomy_arn = _make_role(ctx, iam, pool_id, _TWO_HOURS_S)
    for name, expected in ((capped_name, _ONE_HOUR_S), (roomy_name, _TWO_HOURS_S)):
        stored = iam.get_role(RoleName=name)["Role"]["MaxSessionDuration"]
        assert stored == expected, f"a role stores MaxSessionDuration {stored}, expected {expected}"

    identity_id = ci.get_id(IdentityPoolId=pool_id, AccountId=ctx.account)["IdentityId"]
    token = ci.get_open_id_token(IdentityId=identity_id)["Token"]

    # Controls: two hours on the roomy twin, and one hour (the legal neighbour) on the capped role.
    roomy = _redeem(sts, roomy_arn, token, _TWO_HOURS_S, "two hours, two-hour role")
    roomy_life = _lifetime_s(roomy)
    assert _TWO_HOURS_S - _SLACK_S <= roomy_life <= _TWO_HOURS_S + _SLACK_S, (
        f"a two-hour session expires in {roomy_life:.0f} s"
    )
    assert roomy["AssumedRoleUser"]["Arn"].endswith(f":assumed-role/{roomy_name}/{_SESSION}"), (
        "the two-hour session is not a session of the two-hour role"
    )
    capped = _redeem(sts, capped_arn, token, _ONE_HOUR_S, "one hour, one-hour role")
    capped_life = _lifetime_s(capped)
    assert _ONE_HOUR_S - _SLACK_S <= capped_life <= _ONE_HOUR_S + _SLACK_S, (
        f"a one-hour session expires in {capped_life:.0f} s"
    )

    # The one break: two hours asked of the role IAM caps at one.
    got = _refusal(lambda: sts.assume_role_with_web_identity(
        RoleArn=capped_arn, RoleSessionName=_SESSION, WebIdentityToken=token,
        DurationSeconds=_TWO_HOURS_S,
    ))
    assert got == _REFUSAL, f"two hours on a one-hour role gave {got!r}"

    # The roomy session is live and resolves to its role through an independent read.
    caller = ctx.client("sts", creds={
        "aws_access_key_id": roomy["Credentials"]["AccessKeyId"],
        "aws_secret_access_key": roomy["Credentials"]["SecretAccessKey"],
        "aws_session_token": roomy["Credentials"]["SessionToken"],
    }).get_caller_identity()
    assert caller["Arn"].endswith(f":assumed-role/{roomy_name}/{_SESSION}"), (
        "the two-hour credentials do not resolve to the two-hour role"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
