"""assume-role-with-web-identity-eleventh-managed-session-policy-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-role-with-web-identity-eleventh-managed-session-policy-rejected"
GROUP = "session-policy"
SERVICES = ["sts"]

_MAX_ARNS = 10


def _drop(undo, *gone_codes: str):
    """Cleanup that runs ``undo``; only the listed not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {sorted(got)!r}")


def _retrying(fn, code: str, budget_s: float):
    """Call ``fn``, retrying ``code`` while a new role or policy becomes visible to its reader."""
    deadline = time.monotonic() + budget_s
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or time.monotonic() > deadline:
                raise
        time.sleep(min(2.0 * (attempt + 1), 8.0))
    return fn()


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """AssumeRoleWithWebIdentity takes up to 10 managed session policy ARNs, each of which grants
    its own parameter to the session while an unlisted one does not, and refuses an 11th ARN.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html
    """
    cid = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    sts = ctx.client("sts")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    budget = max(20.0, min(90.0, left / 5))

    stem = ctx.unique_name("sim2real-mps-")
    developer = ctx.unique_name("login.mps.example-")
    pool_id = cid.create_identity_pool(
        IdentityPoolName=stem.replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=developer,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_drop(
        lambda p=pool_id: cid.delete_identity_pool(IdentityPoolId=p), "ResourceNotFoundException"
    ))

    names = [f"{stem}-p{i:02d}" for i in range(1, _MAX_ARNS + 2)]
    values = {}
    policy_arns = []
    for name in names:
        values[name] = ctx.unique_name("v-")
        ssm.put_parameter(
            Name=name, Value=values[name], Type="String",
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_drop(lambda n=name: ssm.delete_parameter(Name=n), "ParameterNotFound"))
        grant = {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "ssm:GetParameter",
                "Resource": f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter/{name}",
            }],
        }
        arn = iam.create_policy(
            PolicyName=name, PolicyDocument=json.dumps(grant),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["Policy"]["Arn"]
        ctx.on_cleanup(_drop(lambda a=arn: iam.delete_policy(PolicyArn=a), "NoSuchEntity"))
        policy_arns.append(arn)

    role = stem[:64]
    trust = {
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
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    every_parameter = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "ssm:GetParameter",
            "Resource": f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter/{stem}-*",
        }],
    }
    iam.put_role_policy(
        RoleName=role, PolicyName="parameters", PolicyDocument=json.dumps(every_parameter)
    )
    ctx.on_cleanup(_drop(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="parameters"), "NoSuchEntity"
    ))

    def web_token() -> str:
        return cid.get_open_id_token_for_developer_identity(
            IdentityPoolId=pool_id, Logins={developer: "member-one"}
        )["Token"]

    listed = [{"arn": a} for a in policy_arns[:_MAX_ARNS]]
    vended = _retrying(
        lambda: sts.assume_role_with_web_identity(
            RoleArn=role_arn, RoleSessionName="ten-arns", WebIdentityToken=web_token(),
            PolicyArns=listed,
        ),
        "AccessDenied", budget,
    )
    keys = vended["Credentials"]
    as_session = ctx.client("ssm", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })
    for name in names[:_MAX_ARNS]:
        got = _retrying(
            lambda n=name: as_session.get_parameter(Name=n), "AccessDeniedException", budget
        )["Parameter"]["Value"]
        assert got == values[name], (
            f"parameter {names.index(name) + 1} read back {got!r} through the session, "
            f"expected {values[name]!r}"
        )

    session_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/ten-arns"
    unlisted = names[_MAX_ARNS]
    code, message = _refusal(lambda: as_session.get_parameter(Name=unlisted))
    denied = (
        f"User: {session_arn} is not authorized to perform: ssm:GetParameter on resource: "
        f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter/{unlisted} because no session policy "
        "allows the ssm:GetParameter action"
    )
    assert (code, message) == ("AccessDeniedException", denied), (
        f"the parameter whose policy was not passed gave {code!r}: {message!r}"
    )

    over = [{"arn": a} for a in policy_arns]
    code, message = _refusal(
        lambda: sts.assume_role_with_web_identity(
            RoleArn=role_arn, RoleSessionName="eleven-arns", WebIdentityToken=web_token(),
            PolicyArns=over,
        )
    )
    assert (code, message) == ("ValidationError", (
        "The limit of ARNs for the PolicyArns parameter was exceeded. "
        f"{_MAX_ARNS} ARNs can be requested at most in an API request."
    )), f"{len(over)} PolicyArns were refused with {code!r}: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
