"""create-user-pool-define-auth-challenge-arn-length-bounds-rejected."""
from __future__ import annotations

import re

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-user-pool-define-auth-challenge-arn-length-bounds-rejected'
GROUP = 'lambda-trigger-validation'
SERVICES = ['cognito-idp']

_MIN, _MAX = 20, 2048


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


def _pool_ids_named(cog, name: str) -> list:
    ids = []
    for page in cog.get_paginator("list_user_pools").paginate(MaxResults=60):
        ids.extend(p["Id"] for p in page["UserPools"] if p["Name"] == name)
    return ids


def _drop_pools_named(cog, name: str) -> None:
    for pool_id in _pool_ids_named(cog, name):
        _delete_pool(cog, pool_id)


def _delete_pool(cog, pool_id: str) -> None:
    try:
        cog.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _trigger_arn(ctx, length: int) -> str:
    head = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:"
    return head + "d" * (length - len(head))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A define-auth-challenge trigger ARN of 2049 or 19 characters fails its length constraint
    with InvalidParameterException; one of 20 passes it and is refused only for its Region,
    no refused create makes a pool, and an in-Region function ARN is stored as sent.
    """
    # The short value is sent as written: client-side validation would stop it before AWS.
    cog = ctx.client("cognito-idp", config=Config(parameter_validation=False))
    short_arn = "arn:aws:lambda:x:1:f"
    # Still within the ARN pattern, so the length is the only constraint it breaks.
    short_refused = "arn:aws:lambda::1:f"
    assert (len(short_arn), len(short_refused)) == (_MIN, _MIN - 1), (short_arn, short_refused)

    refused_name = ctx.unique_name("sim2real-behav-dac-refused-")
    ctx.on_cleanup(lambda: _drop_pools_named(cog, refused_name))
    for value, bound in ((_trigger_arn(ctx, _MAX + 1), f"less than or equal to {_MAX}"),
                         (short_refused, f"greater than or equal to {_MIN}")):
        code, msg = _refusal(lambda value=value: cog.create_user_pool(
            PoolName=refused_name, UserPoolTags={"sim2real": "dac-length"},
            LambdaConfig={"DefineAuthChallenge": value}))
        assert code == "InvalidParameterException", f"{len(value)}-char trigger gave {code!r}"
        want = (f"1 validation error detected: Value '{value}' at 'lambdaConfig.defineAuthChallenge' "
                f"failed to satisfy constraint: Member must have length {bound}")
        assert msg == want, f"{len(value)}-char trigger refused with {msg[:300]!r}"

    # At 20 characters the length holds and the ARN's Region is what is refused.
    code, msg = _refusal(lambda: cog.create_user_pool(
        PoolName=refused_name, UserPoolTags={"sim2real": "dac-length"},
        LambdaConfig={"DefineAuthChallenge": short_arn}))
    assert (code, msg) == ("InvalidParameterException",
                           "Cross-region lambda functions are not supported"), (code, msg)

    leaked = _pool_ids_named(cog, refused_name)
    assert leaked == [], f"a refused create still made {len(leaked)} pool(s) of that name"

    in_region = (f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:"
                 f"{ctx.unique_name('sim2real-behav-dac-fn-')}")
    created = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-dac-ok-"), UserPoolTags={"sim2real": "dac-length"},
        LambdaConfig={"DefineAuthChallenge": in_region})["UserPool"]
    pool_id = created["Id"]
    ctx.on_cleanup(lambda: _delete_pool(cog, pool_id))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), f"the pool id is {pool_id!r}"
    want_arn = f"arn:aws:cognito-idp:{ctx.region}:{ctx.account}:userpool/{pool_id}"
    assert created["Arn"] == want_arn, f"the pool ARN is {created['Arn']!r}"
    stored = cog.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("LambdaConfig", {})
    assert stored == {"DefineAuthChallenge": in_region}, f"the in-Region trigger read back as {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
