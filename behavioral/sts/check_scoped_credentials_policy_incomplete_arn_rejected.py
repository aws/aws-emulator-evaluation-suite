"""scoped-credentials-policy-incomplete-arn-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scoped-credentials-policy-incomplete-arn-rejected"
GROUP = "session-policy"
SERVICES = ["sts"]

_SHORT_ARN = "arn:aws:sqs"
_FULL_ARN = "arn:aws:sqs:*:*:*"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {sorted(got)!r}")


def _once_authenticated(fn, ctx, attempts: int = 10, code: str = "InvalidClientTokenId"):
    """``fn()``, retried while a just-issued key or policy is not yet seen (``code``)."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            left = ctx.time_left()
            left = 300.0 if left is None else left
            if (exc.response["Error"]["Code"] != code
                    or attempt == attempts - 1 or left < 30):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _scoped_identity(ctx, creds: dict) -> str:
    """The caller ARN GetCallerIdentity reports when signed with scoped ``creds``."""
    client = ctx.client("sts", creds={"aws_access_key_id": creds["AccessKeyId"],
                                      "aws_secret_access_key": creds["SecretAccessKey"],
                                      "aws_session_token": creds["SessionToken"]})
    return _once_authenticated(client.get_caller_identity, ctx)["Arn"]


def _policy(resource: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:GetQueueAttributes", "Resource": resource}],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A GetScopedCredentials scope-down policy naming the short ARN arn:aws:sqs is refused with
    MalformedPolicyDocument; the same request with arn:aws:sqs:*:*:* returns scoped credentials.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html
    """
    iam = ctx.client("iam")
    user_name = ctx.unique_name("sim2real-scopearn-")
    user = iam.create_user(UserName=user_name, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]
    ctx.on_cleanup(_teardown(lambda n=user_name: iam.delete_user(UserName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[\w-]*:iam::{ctx.account}:user/{re.escape(user_name)}", user["Arn"]), (
        f"CreateUser returned an ARN of unexpected shape: {user['Arn']!r}"
    )
    allow = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["sts:*", "sqs:GetQueueAttributes"], "Resource": "*"}]}
    iam.put_user_policy(UserName=user_name, PolicyName="allow", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda n=user_name: iam.delete_user_policy(UserName=n, PolicyName="allow"), "NoSuchEntity"))
    key = iam.create_access_key(UserName=user_name)["AccessKey"]
    ctx.on_cleanup(_teardown(
        lambda n=user_name, k=key["AccessKeyId"]: iam.delete_access_key(UserName=n, AccessKeyId=k),
        "NoSuchEntity"))
    sts = ctx.client("sts", creds={"aws_access_key_id": key["AccessKeyId"],
                                   "aws_secret_access_key": key["SecretAccessKey"]})
    who = _once_authenticated(sts.get_caller_identity, ctx)
    assert who["Arn"] == user["Arn"], f"the new key identifies as {who['Arn']!r}"

    issued = _once_authenticated(lambda: sts.get_session_token(DurationSeconds=3600), ctx)["Credentials"]
    session = ctx.client("sts", creds={"aws_access_key_id": issued["AccessKeyId"],
                                       "aws_secret_access_key": issued["SecretAccessKey"],
                                       "aws_session_token": issued["SessionToken"]})
    _once_authenticated(session.get_caller_identity, ctx)

    # Positive control: the completed six-field form is accepted.
    scoped = _once_authenticated(lambda: session.get_scoped_credentials(
        Policy=_policy(_FULL_ARN), DurationSeconds=900), ctx, code="AccessDenied")
    scoped_key = scoped["Credentials"]["AccessKeyId"]
    assert re.fullmatch(r"ASIA[A-Z0-9]{12,124}", scoped_key), (
        f"GetScopedCredentials returned an access key id of unexpected shape: {scoped_key[:4]!r}"
    )
    assert _scoped_identity(ctx, scoped["Credentials"]) == user["Arn"], (
        "the scoped credentials do not identify as the user that minted the session"
    )

    # The break: only the scope-down policy resource changes, to the short ARN.
    got = _refused(lambda: session.get_scoped_credentials(
        Policy=_policy(_SHORT_ARN), DurationSeconds=900))
    assert got == ("MalformedPolicyDocument", f"The following resources are invalid : {_SHORT_ARN}"), (
        f"a scope-down policy naming {_SHORT_ARN!r} answered {got!r}"
    )

    # The identical request with the resource completed is accepted again.
    again = session.get_scoped_credentials(Policy=_policy(_FULL_ARN), DurationSeconds=900)
    again_key = again["Credentials"]["AccessKeyId"]
    assert re.fullmatch(r"ASIA[A-Z0-9]{12,124}", again_key), (
        f"the restored GetScopedCredentials returned an access key id of unexpected shape: {again_key[:4]!r}"
    )
    assert _scoped_identity(ctx, again["Credentials"]) == user["Arn"], (
        "the restored scoped credentials do not identify as the user that minted the session"
    )
    assert again_key != scoped_key, (
        "a second GetScopedCredentials call handed back the first call's access key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
