"""session-token-credentials-reach-scoped-and-delegated-token-operations."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-token-credentials-reach-scoped-and-delegated-token-operations"
GROUP = "session-token-scope"
SERVICES = ["sts"]

_NOT_A_TRADE_IN_TOKEN = "opaque-value-that-is-no-trade-in-token"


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


def _answer(fn) -> tuple[str, str]:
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


def _creds(c: dict) -> dict:
    return {
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    }


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetSessionToken credentials, refused for GetFederationToken, may still call
    GetScopedCredentials (keeping the user identity) and reach GetDelegatedAccessToken's own
    trade-in token validation exactly as the user's long-term key does.
    """
    iam = ctx.client("iam")
    user_name = ctx.unique_name("sim2real-gstscope-")
    user = iam.create_user(UserName=user_name, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]
    ctx.on_cleanup(_teardown(lambda n=user_name: iam.delete_user(UserName=n), "NoSuchEntity"))
    user_arn = user["Arn"]
    assert re.fullmatch(rf"arn:aws[\w-]*:iam::{ctx.account}:user/{re.escape(user_name)}", user_arn), (
        f"CreateUser returned an ARN of unexpected shape: {user_arn!r}"
    )
    allow_sts = {"Version": "2012-10-17",
                 "Statement": [{"Effect": "Allow", "Action": "sts:*", "Resource": "*"}]}
    iam.put_user_policy(UserName=user_name, PolicyName="allow-sts",
                        PolicyDocument=json.dumps(allow_sts))
    ctx.on_cleanup(_teardown(
        lambda n=user_name: iam.delete_user_policy(UserName=n, PolicyName="allow-sts"),
        "NoSuchEntity",
    ))
    key = iam.create_access_key(UserName=user_name)["AccessKey"]
    ctx.on_cleanup(_teardown(
        lambda n=user_name, k=key["AccessKeyId"]: iam.delete_access_key(UserName=n, AccessKeyId=k),
        "NoSuchEntity",
    ))
    long_term = ctx.client("sts", creds={"aws_access_key_id": key["AccessKeyId"],
                                         "aws_secret_access_key": key["SecretAccessKey"]})
    who = _once_authenticated(long_term.get_caller_identity, ctx)
    assert who["Arn"] == user_arn, f"the new key identifies as {who['Arn']!r}, not {user_arn!r}"

    issued = _once_authenticated(lambda: long_term.get_session_token(DurationSeconds=3600), ctx)
    session = ctx.client("sts", creds=_creds(issued["Credentials"]))
    assert _once_authenticated(session.get_caller_identity, ctx)["Arn"] == user_arn, (
        "the session token does not identify as the user that requested it"
    )

    # Control: this session is under the session-credentials restriction.
    refused = _answer(lambda: session.get_federation_token(Name="gst-control"))
    assert refused == ("AccessDenied", "Cannot call GetFederationToken with session credentials"), (
        f"GetFederationToken with session-token credentials answered {refused!r}"
    )

    # GetScopedCredentials is one of the operations such a session may call.
    scope = json.dumps({"Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "sts:GetCallerIdentity",
                                       "Resource": "*"}]})
    scoped = _once_authenticated(lambda: session.get_scoped_credentials(
        Policy=scope, DurationSeconds=900), ctx, code="AccessDenied")
    scoped_key = scoped["Credentials"]["AccessKeyId"]
    assert re.fullmatch(r"ASIA[A-Z0-9]{12,124}", scoped_key), (
        f"GetScopedCredentials returned an access key id of unexpected shape: {scoped_key[:4]!r}"
    )
    assert scoped_key != issued["Credentials"]["AccessKeyId"], (
        "GetScopedCredentials handed back the calling session's own access key"
    )
    scoped_sts = ctx.client("sts", creds=_creds(scoped["Credentials"]))
    scoped_who = _once_authenticated(scoped_sts.get_caller_identity, ctx)
    assert scoped_who["Arn"] == user_arn, (
        f"the scoped session identifies as {scoped_who['Arn']!r}, not the user {user_arn!r}"
    )

    # GetDelegatedAccessToken is not refused for session credentials: the session reaches the
    # same trade-in token validation as the long-term key, the twin it is compared with.
    from_key = _answer(lambda: long_term.get_delegated_access_token(TradeInToken=_NOT_A_TRADE_IN_TOKEN))
    from_session = _answer(lambda: session.get_delegated_access_token(TradeInToken=_NOT_A_TRADE_IN_TOKEN))
    assert from_key == ("ValidationError", "Invalid trade-in token"), (
        f"the long-term key's GetDelegatedAccessToken answered {from_key!r}"
    )
    assert from_session == from_key, (
        f"session-token credentials got {from_session!r} from GetDelegatedAccessToken, "
        f"where the long-term key got {from_key!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
