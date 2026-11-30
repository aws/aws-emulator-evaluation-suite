"""verify-user-attribute-after-pool-deletion-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-user-attribute-after-pool-deletion-rejected"
GROUP = "token-scope"
SERVICES = ["cognito-idp"]

_PASSWORD = "Attr-Verify-9k!Q"
_NO_PENDING_CODE = "Invalid code provided, please request a code again."


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _signed_in_pool(ctx, cip, label):
    """A user pool with one confirmed user; returns (pool id, that user's access token)."""
    pool_id = cip.create_user_pool(
        PoolName=ctx.unique_name(f"sim2real-behav-{label}-"),
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: cip.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = cip.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=f"{label}-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    cip.admin_create_user(
        UserPoolId=pool_id,
        Username="attr-owner",
        MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": "success@simulator.amazonses.com"}],
    )
    cip.admin_set_user_password(
        UserPoolId=pool_id, Username="attr-owner", Password=_PASSWORD, Permanent=True
    )
    token = cip.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": "attr-owner", "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]["AccessToken"]
    return pool_id, token


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """An unexpired access token outlives its deleted user pool: VerifyUserAttribute with it is
    refused with ResourceNotFoundException naming the pool, while a live pool's token still reaches it.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_VerifyUserAttribute.html
    """
    cip = ctx.client("cognito-idp")
    doomed_pool, doomed_token = _signed_in_pool(ctx, cip, "attr-doomed")
    kept_pool, kept_token = _signed_in_pool(ctx, cip, "attr-kept")

    def verify(token):
        return cip.verify_user_attribute(AccessToken=token, AttributeName="email", Code="314159")

    # Control: on a live pool the token is accepted and the call reaches the code check.
    before = _refusal(lambda: verify(doomed_token))
    assert before == ("ExpiredCodeException", _NO_PENDING_CODE), (
        f"VerifyUserAttribute on a live pool with no code requested answered {before!r}, "
        f"expected ('ExpiredCodeException', {_NO_PENDING_CODE!r})"
    )
    me = cip.get_user(AccessToken=doomed_token)
    assert me["Username"] == "attr-owner", f"GetUser named {me['Username']!r}, expected 'attr-owner'"

    cip.delete_user_pool(UserPoolId=doomed_pool)
    deadline = time.monotonic() + max(10.0, min(120.0, _time_left(ctx) / 3))
    gone = None
    while gone is None:
        try:
            cip.describe_user_pool(UserPoolId=doomed_pool)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            gone = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
        else:
            # The delete may show late; keep reading until the pool is reported missing.
            if time.monotonic() >= deadline:
                raise AssertionError("DescribeUserPool still returned the pool after its delete")
            time.sleep(2)
    assert gone == ("ResourceNotFoundException", f"User pool {doomed_pool} does not exist."), (
        f"DescribeUserPool after the delete answered {gone!r}"
    )

    after = _refusal(lambda: verify(doomed_token))
    expected = ("ResourceNotFoundException", f"User pool {doomed_pool} does not exist.")
    assert after == expected, (
        f"VerifyUserAttribute with a token of the deleted pool answered {after!r}, expected {expected!r}"
    )

    # The twin pool is untouched: its token still reaches the attribute-verification step.
    kept = _refusal(lambda: verify(kept_token))
    assert kept == ("ExpiredCodeException", _NO_PENDING_CODE), (
        f"VerifyUserAttribute on the surviving pool answered {kept!r}, "
        f"expected ('ExpiredCodeException', {_NO_PENDING_CODE!r})"
    )
    still = cip.describe_user_pool(UserPoolId=kept_pool)["UserPool"]["Id"]
    assert still == kept_pool, "DescribeUserPool of the surviving pool returned a different pool id"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
