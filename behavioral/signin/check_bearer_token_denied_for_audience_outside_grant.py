"""bearer-token-denied-for-audience-outside-grant."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bearer-token-denied-for-audience-outside-grant"
GROUP = "bearer-tokens"
SERVICES = ["signin", "iam", "sts"]

AUDIENCE = "ecr.amazonaws.com"
# The service principal the first grant names instead of the requested audience.
OTHER = "bedrock.amazonaws.com"
LIFETIME_S = 300
# Sent while a new access key has not yet reached every endpoint host.
_NOT_AUTHENTICATED = "The request signature or credentials could not be authenticated."
_DENIED = "Unauthorized, principal does not have permission for action: signin:CreateBearerToken"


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


def _refusal(ctx, call) -> tuple[str, str]:
    """The (code, message) ``call()`` is refused with once the new key is recognised everywhere.

    An unexpected success raises.
    """
    delay = 1.0
    for attempt in range(10):
        try:
            result = call()
        except ClientError as exc:
            code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
            if message != _NOT_AUTHENTICATED or attempt == 9 or ctx.time_left() < delay + 30:
                return code, message
        else:
            raise AssertionError(
                f"expected a refusal, but a token of type {result.get('tokenType')!r} was issued"
            )
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _grant(ctx, audiences: list[str]) -> str:
    """An identity policy allowing CreateBearerToken for exactly ``audiences``."""
    arns = [
        f"arn:aws:signin:{ctx.region}:{ctx.account}:service-principal/{name}" for name in audiences
    ]
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "signin:CreateBearerToken", "Resource": arns}
            ],
        }
    )


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBearerToken is authorized per audience: a grant naming another service principal
    refuses a token for ECR, and the identical request succeeds once the grant names ECR too.
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-behav-bearer-")
    made = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    user_arn = made["User"]["Arn"]
    assert user_arn == f"arn:aws:iam::{ctx.account}:user/{user}", (
        f"CreateUser returned an ARN of length {len(user_arn)} not in the user ARN form"
    )

    iam.put_user_policy(
        UserName=user, PolicyName="bearer-audience", PolicyDocument=_grant(ctx, [OTHER])
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_user_policy(UserName=user, PolicyName="bearer-audience"),
            "NoSuchEntity",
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

    def mint():
        return own.create_bearer_token(
            grantType="client_credentials", resource=AUDIENCE, durationSeconds=LIFETIME_S
        )

    code, message = _refusal(ctx, mint)
    assert code == "AccessDeniedException", f"an audience outside the grant gave {code!r}"
    assert message == _DENIED, f"the refusal message was {message!r}"

    iam.put_user_policy(
        UserName=user, PolicyName="bearer-audience", PolicyDocument=_grant(ctx, [OTHER, AUDIENCE])
    )
    issued = _until_accepted(ctx, mint, ("AccessDeniedException",))
    assert issued["tokenType"] == "Bearer", f"the widened grant gave {issued['tokenType']!r}"
    token = issued["accessToken"]
    assert isinstance(token, str) and 1 <= len(token) <= 4096, (
        f"accessToken is not a 1-4096 character string (length {len(token)})"
    )
    assert 0 <= LIFETIME_S - issued["expiresIn"] <= 10, (
        f"expiresIn was {issued['expiresIn']!r} for a requested {LIFETIME_S}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
