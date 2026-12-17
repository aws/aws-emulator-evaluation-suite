"""bearer-token-minted-for-own-user-names-that-user."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bearer-token-minted-for-own-user-names-that-user"
GROUP = "bearer-tokens"
SERVICES = ["signin", "iam", "sts"]

AUDIENCE = "ecr.amazonaws.com"
REQUESTED_S = 900
DEFAULT_S = 43200
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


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


def _until_accepted(ctx, call, retry_codes: tuple[str, ...]):
    """``call()`` retried while IAM is still propagating a new key or policy (at most 10 tries)."""
    delay = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in retry_codes or attempt == 9 or ctx.time_left() < delay + 30:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bearer token an IAM user mints introspects as active for that user and the named resource,
    with exactly the requested lifetime, and with the 12-hour default when no duration is sent.
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-behav-bearer-")
    made = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    user_arn = made["User"]["Arn"]
    assert user_arn == f"arn:aws:iam::{ctx.account}:user/{user}", (
        f"CreateUser returned an ARN of length {len(user_arn)} not in the user ARN form"
    )

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["signin:CreateBearerToken", "signin:IntrospectOAuth2Token"],
                "Resource": "*",
            }
        ],
    }
    iam.put_user_policy(UserName=user, PolicyName="bearer-token", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_user_policy(UserName=user, PolicyName="bearer-token"), "NoSuchEntity"
        )
    )
    key = iam.create_access_key(UserName=user)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(
        _teardown(
            lambda k=key_id: iam.delete_access_key(UserName=user, AccessKeyId=k), "NoSuchEntity"
        )
    )
    creds = {"aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"]}

    who = _until_accepted(
        ctx, ctx.client("sts", creds=creds).get_caller_identity, ("InvalidClientTokenId",)
    )
    assert who["Arn"] == user_arn, "the new access key did not sign as the user it was created for"

    own = ctx.client("signin", creds=creds)
    issued = _until_accepted(
        ctx,
        lambda: own.create_bearer_token(
            grantType="client_credentials", resource=AUDIENCE, durationSeconds=REQUESTED_S
        ),
        ("AccessDeniedException", "UnrecognizedClientException"),
    )
    token = issued["accessToken"]
    assert isinstance(token, str) and 1 <= len(token) <= 4096, (
        f"accessToken is not a 1-4096 character string (length {len(token)})"
    )
    assert issued["tokenType"] == "Bearer", f"tokenType was {issued['tokenType']!r}"
    assert 0 <= REQUESTED_S - issued["expiresIn"] <= 10, (
        f"expiresIn was {issued['expiresIn']!r} for a requested duration of {REQUESTED_S}"
    )

    seen = _until_accepted(
        ctx,
        lambda: own.introspect_oauth2_token_with_iam(token=token, tokenTypeHint="access_token"),
        ("AccessDeniedException",),
    )
    assert seen["active"] is True, f"the fresh token introspected with active={seen['active']!r}"
    assert seen["tokenType"] == "access_token", f"tokenType was {seen['tokenType']!r}"
    assert seen["aud"] == AUDIENCE, f"aud was {seen['aud']!r}, expected {AUDIENCE!r}"
    assert seen["sub"] == user_arn, "sub does not name the IAM user whose key minted the token"
    assert seen["accountId"] == ctx.account, "accountId is not the account the user lives in"
    assert seen["exp"] - seen["iat"] == REQUESTED_S, (
        f"exp - iat is {seen['exp'] - seen['iat']!r}, expected the requested {REQUESTED_S}"
    )
    session_arn = seen["signinSession"]
    session_form = rf"arn:aws:signin:{ctx.region}:{ctx.account}:session/{_UUID}"
    assert re.fullmatch(session_form, session_arn), (
        f"signinSession (length {len(session_arn)}) is not a sign-in session ARN in this account"
    )

    # Minting a bearer token leaves the user with no listed sign-in session.
    pages = ctx.client("signin").get_paginator("list_sessions").paginate(principalArn=user_arn)
    listed = [item for page in pages for item in page["items"]]
    assert listed == [], f"ListSessions for the token's user returned {len(listed)} session(s)"

    default = _until_accepted(
        ctx,
        lambda: own.create_bearer_token(grantType="client_credentials", resource=AUDIENCE),
        ("AccessDeniedException",),
    )
    assert 0 <= DEFAULT_S - default["expiresIn"] <= 10, (
        f"expiresIn was {default['expiresIn']!r} with no duration; the default is {DEFAULT_S}"
    )
    lasting = _until_accepted(
        ctx,
        lambda: own.introspect_oauth2_token_with_iam(token=default["accessToken"]),
        ("AccessDeniedException",),
    )
    assert lasting["exp"] - lasting["iat"] == DEFAULT_S, (
        f"exp - iat is {lasting['exp'] - lasting['iat']!r} with no duration, expected {DEFAULT_S}"
    )
    assert lasting["sub"] == user_arn, "the default-lifetime token names a different subject"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
