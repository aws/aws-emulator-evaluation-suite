"""create-user-pool-verify-challenge-arn-non-numeric-account-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-user-pool-verify-challenge-arn-non-numeric-account-rejected'
GROUP = 'validation'
SERVICES = ['cognito-idp']

_TRIGGER_ARN_RULE = (
    r"arn:[\w+=/,.@-]+:[\w+=/,.@-]+:([\w+=/,.@-]*)?:[0-9]+:[\w+=/,.@-]+(:[\w+=/,.@-]+)?"
    r"(:[\w+=/,.@-]+)?"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the pool's not-found code means it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _pool_with_verifier(ctx, idp, prefix: str, verifier: str) -> str:
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name(prefix), LambdaConfig={"VerifyAuthChallengeResponse": verifier}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    return pool_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The account field of a VerifyAuthChallengeResponse ARN must be digits: CreateUserPool refuses
    a word there and stores the ARN carrying the numeric account id, alone in LambdaConfig.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-verify-auth-challenge-response.html
    """
    idp = ctx.client("cognito-idp")
    # No custom authentication flow runs in this pool, so the function is never invoked.
    fn = ctx.unique_name("sim2real-behav-verify-")
    good = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    worded = f"arn:aws:lambda:{ctx.region}:owner:function:{fn}"

    pool_id = _pool_with_verifier(ctx, idp, "sim2real-behav-verify-ok-", good)
    config = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["LambdaConfig"]
    assert config == {"VerifyAuthChallengeResponse": good}, f"LambdaConfig read back as {config!r}"

    try:
        stray = _pool_with_verifier(ctx, idp, "sim2real-behav-verify-bad-", worded)
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"a word in the ARN's account field was accepted: pool {stray!r}")
    assert refusal == (
        "InvalidParameterException",
        f"1 validation error detected: Value '{worded}' at 'lambdaConfig.verifyAuthChallengeResponse' "
        f"failed to satisfy constraint: Member must satisfy regular expression pattern: "
        f"{_TRIGGER_ARN_RULE}",
    ), f"a non-numeric account field gave {refusal!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
