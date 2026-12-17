"""enhanced-flow-session-lasts-one-hour-after-iam-raises-the-role-max-session."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "enhanced-flow-session-lasts-one-hour-after-iam-raises-the-role-max-session"
GROUP = "session-lifetime"
SERVICES = ["cognito-identity", "iam"]

_ONE_HOUR_S = 3600
_TWELVE_HOURS_S = 43200
# The expiry is read against the runner's clock, which may drift a little from AWS's.
_SKEW_S = 300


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


def _vend(ci, region: str, pool_id: str, developer: str, user: str) -> tuple[dict, float]:
    """Credentials for ``user``'s developer identity and how many seconds past the request they expire."""
    minted = ci.get_open_id_token_for_developer_identity(IdentityPoolId=pool_id, Logins={developer: user})
    assert re.fullmatch(rf"{re.escape(region)}:[0-9a-f-]{{36}}", minted["IdentityId"]), (
        f"the minted identity id has an unexpected form: {minted['IdentityId']!r}"
    )
    asked_at = datetime.datetime.now(datetime.timezone.utc)
    answer = _until_accepted(
        lambda: ci.get_credentials_for_identity(
            IdentityId=minted["IdentityId"], Logins={"cognito-identity.amazonaws.com": minted["Token"]}
        ),
        "InvalidIdentityPoolConfigurationException",
    )
    assert answer["IdentityId"] == minted["IdentityId"], "credentials were vended for another identity"
    creds = answer["Credentials"]
    lifetime = (creds["Expiration"] - asked_at).total_seconds()
    return {
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretKey"],
        "aws_session_token": creds["SessionToken"],
    }, lifetime


@tags(
    "axis:happy-path",
    "cap:c7",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Enhanced-flow credentials expire one hour after they are vended, both before and after IAM
    raises the role's maximum session duration to twelve hours, and IAM serves each session.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_update-role-settings.html
    """
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    developer = f"signin.{ctx.unique_name('sim2real.hour.')}"

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_hour_"),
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

    role_name = ctx.unique_name("sim2real-xsvc-hour-")
    created = iam.create_role(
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
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role_name), "NoSuchEntity"))
    role_arn = created["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole answered an ARN of unexpected form: {role_arn!r}"
    )
    default = _until_accepted(lambda: iam.get_role(RoleName=role_name), "NoSuchEntity")["Role"][
        "MaxSessionDuration"
    ]
    assert default == _ONE_HOUR_S, (
        f"a new role's maximum session reads {default!r} s, expected {_ONE_HOUR_S}"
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

    before, before_s = _vend(ci, ctx.region, pool_id, developer, ctx.unique_name("early-"))
    assert abs(before_s - _ONE_HOUR_S) <= _SKEW_S, (
        f"credentials vended under a one-hour role expire {before_s:.0f} s out, expected about {_ONE_HOUR_S}"
    )
    iam_before = ctx.client("iam", creds=before)
    seen = _until_accepted(lambda: iam_before.get_role(RoleName=role_name), "AccessDenied", "InvalidClientTokenId")["Role"]
    assert seen["Arn"] == role_arn, f"the first session read role {seen['Arn']!r}"

    iam.update_role(RoleName=role_name, MaxSessionDuration=_TWELVE_HOURS_S)
    # IAM reads converge on a write; poll the setting before vending under it.
    for _ in range(15):
        raised = iam.get_role(RoleName=role_name)["Role"]["MaxSessionDuration"]
        if raised == _TWELVE_HOURS_S:
            break
        time.sleep(2)
    assert raised == _TWELVE_HOURS_S, f"after UpdateRole the maximum session reads {raised!r} s"

    after, after_s = _vend(ci, ctx.region, pool_id, developer, ctx.unique_name("late-"))
    assert abs(after_s - _ONE_HOUR_S) <= _SKEW_S, (
        f"credentials vended under a twelve-hour role expire {after_s:.0f} s out, expected about {_ONE_HOUR_S}"
    )
    iam_after = ctx.client("iam", creds=after)
    read = _until_accepted(lambda: iam_after.get_role(RoleName=role_name), "AccessDenied", "InvalidClientTokenId")["Role"]
    assert read["MaxSessionDuration"] == _TWELVE_HOURS_S, (
        f"the second session reads a maximum session of {read['MaxSessionDuration']!r} s"
    )

    # The session vended first is still served after the role setting changed.
    still = iam_before.get_role(RoleName=role_name)["Role"]
    assert still["MaxSessionDuration"] == _TWELVE_HOURS_S, (
        f"the first session now reads a maximum session of {still['MaxSessionDuration']!r} s"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
