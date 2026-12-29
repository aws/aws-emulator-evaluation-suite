"""create-user-pool-pre-authentication-arn-without-scheme-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-user-pool-pre-authentication-arn-without-scheme-rejected'
GROUP = 'validation'
SERVICES = ['cognito-idp']

_ARN_PATTERN = (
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


def _create(ctx, idp, name: str, trigger: str) -> str:
    pool_id = idp.create_user_pool(
        PoolName=name, LambdaConfig={"PreAuthentication": trigger}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    return pool_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A PreAuthentication trigger must be an ARN: CreateUserPool refuses the function's ARN with its
    leading 'arn:' scheme dropped, and stores the same ARN with the scheme exactly as sent.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-pre-authentication.html
    """
    idp = ctx.client("cognito-idp")
    # The function is never invoked: no user of this pool signs in.
    fn = ctx.unique_name("sim2real-behav-preauth-")
    arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    schemeless = arn[len("arn:"):]

    try:
        stray = _create(ctx, idp, ctx.unique_name("sim2real-behav-preauth-bad-"), schemeless)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"CreateUserPool accepted a PreAuthentication without 'arn:': {stray!r}")
    assert got == (
        "InvalidParameterException",
        f"1 validation error detected: Value '{schemeless}' at 'lambdaConfig.preAuthentication' "
        f"failed to satisfy constraint: Member must satisfy regular expression pattern: {_ARN_PATTERN}",
    ), f"a PreAuthentication without its scheme gave {got!r}"

    pool_id = _create(ctx, idp, ctx.unique_name("sim2real-behav-preauth-ok-"), arn)
    stored = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["LambdaConfig"]
    assert stored == {"PreAuthentication": arn}, f"LambdaConfig read back as {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
