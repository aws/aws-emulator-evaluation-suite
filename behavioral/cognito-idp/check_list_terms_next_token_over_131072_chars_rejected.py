"""list-terms-next-token-over-131072-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-terms-next-token-over-131072-chars-rejected"
GROUP = "terms"
SERVICES = ["cognito-idp"]

_TOKEN_MAX = 131072


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_pool(idp, pool_id):
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTerms validates NextToken length first: a 131073-character token fails the length
    constraint, while one of exactly 131072 characters passes it and is judged as a token."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-termstok-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda: _drop_pool(idp, pool_id))

    first = idp.list_terms(UserPoolId=pool_id, MaxResults=10)
    assert first["Terms"] == [], f"a new pool listed terms {first['Terms']!r}"
    assert "NextToken" not in first, f"an empty listing carried a NextToken: {first!r}"

    at_limit = _refusal(lambda: idp.list_terms(UserPoolId=pool_id, NextToken="t" * _TOKEN_MAX))
    want_token = (
        "InvalidParameterException",
        "Invalid pagination token provided",
    )
    assert at_limit == want_token, (
        f"a 131072-character NextToken was answered {at_limit!r}, expected {want_token!r}"
    )

    too_long = "t" * (_TOKEN_MAX + 1)
    over = _refusal(lambda: idp.list_terms(UserPoolId=pool_id, NextToken=too_long))
    want_length = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{too_long}' at 'nextToken' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_TOKEN_MAX}",
    )
    assert over == want_length, (
        f"a 131073-character NextToken was answered {over[0]!r} with a "
        f"{len(over[1])}-character message ending {over[1][-300:]!r}, expected the length "
        f"refusal echoing the token"
    )

    again = idp.list_terms(UserPoolId=pool_id)
    assert again["Terms"] == [], f"after the refusals the pool lists terms {again['Terms']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
