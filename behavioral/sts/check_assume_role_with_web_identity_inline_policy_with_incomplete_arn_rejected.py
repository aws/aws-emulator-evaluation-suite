"""assume-role-with-web-identity-inline-policy-with-incomplete-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-role-with-web-identity-inline-policy-with-incomplete-arn-rejected"
GROUP = "session-policy"
SERVICES = ["sts"]

# Four of the six fields: no account and no resource.
_TRUNCATED = "arn:aws:ssm:*"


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


def _scope(resource: str) -> str:
    """An inline session policy allowing GetParameter on ``resource``."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "ssm:GetParameter", "Resource": resource}],
    })


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """AssumeRoleWithWebIdentity refuses an inline session policy whose Resource is an ARN missing
    its account and resource fields, while the same policy with the full parameter ARN is
    accepted and its session reads that parameter.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html
    """
    cid = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    sts = ctx.client("sts")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    budget = max(20.0, min(90.0, left / 4))

    label = ctx.unique_name("sim2real-wip-")
    issuer = ctx.unique_name("login.wip.example-")
    pool_id = cid.create_identity_pool(
        IdentityPoolName=label.replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        DeveloperProviderName=issuer,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_drop(
        lambda p=pool_id: cid.delete_identity_pool(IdentityPoolId=p), "ResourceNotFoundException"
    ))

    content = ctx.unique_name("content-")
    ssm.put_parameter(
        Name=label, Value=content, Type="String", Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_drop(lambda n=label: ssm.delete_parameter(Name=n), "ParameterNotFound"))
    exact = f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter/{label}"

    federated = {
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
        RoleName=label[:64], AssumeRolePolicyDocument=json.dumps(federated),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda r=label[:64]: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=label[:64], PolicyName="read", PolicyDocument=_scope(exact))
    ctx.on_cleanup(_drop(
        lambda r=label[:64]: iam.delete_role_policy(RoleName=r, PolicyName="read"), "NoSuchEntity"
    ))

    def exchange(session: str, policy: str):
        token = cid.get_open_id_token_for_developer_identity(
            IdentityPoolId=pool_id, Logins={issuer: "app-user"}
        )["Token"]
        return sts.assume_role_with_web_identity(
            RoleArn=role_arn, RoleSessionName=session, WebIdentityToken=token, Policy=policy
        )

    granted = _retrying(lambda: exchange("exact-arn", _scope(exact)), "AccessDenied", budget)
    keys = granted["Credentials"]
    as_app = ctx.client("ssm", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })
    read = _retrying(lambda: as_app.get_parameter(Name=label), "AccessDeniedException", budget)
    assert read["Parameter"]["Value"] == content, (
        f"the web identity session read {read['Parameter']['Value']!r}, expected {content!r}"
    )

    code, message = _refusal(lambda: exchange("truncated-arn", _scope(_TRUNCATED)))
    assert (code, message) == (
        "MalformedPolicyDocument",
        "The following resources are invalid. They must be either '*' or an arn pattern: "
        f"{_TRUNCATED}",
    ), f"an inline session policy naming {_TRUNCATED!r} was refused with {code!r}: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
