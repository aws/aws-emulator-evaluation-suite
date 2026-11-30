"""admin-list-groups-for-user-next-token-over-65535-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-list-groups-for-user-next-token-over-65535-chars-rejected"
GROUP = "limits"
SERVICES = ["cognito-idp"]

# The bound enforced on the request, below the 131072 the API reference states.
_MAX_TOKEN = 65535
_DOCUMENTED_MAX = 131072


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shorten(text: str) -> str:
    return text if len(text) <= 300 else f"{text[:150]}...<{len(text)} chars>...{text[-150:]}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A group-membership page token over 65535 characters is refused by its length bound, the
    131072 the reference states included, while 65535 passes the bound and an issued token pages on.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-grptok-"),
        UserPoolTags={"sim2real": "group-page-token-length"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    member = ctx.unique_name("sim2real-behav-grptok-u-")
    idp.admin_create_user(UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _teardown(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=member),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    groups = []
    for label in ("alpha", "beta"):
        group = f"{label}-{ctx.unique_name('g-')}"
        idp.create_group(UserPoolId=pool_id, GroupName=group)
        ctx.on_cleanup(
            _teardown(
                lambda g=group: idp.delete_group(UserPoolId=pool_id, GroupName=g),
                "ResourceNotFoundException",
            )
        )
        idp.admin_add_user_to_group(UserPoolId=pool_id, Username=member, GroupName=group)
        groups.append(group)

    first = idp.admin_list_groups_for_user(UserPoolId=pool_id, Username=member, Limit=1)
    issued = first.get("NextToken")
    assert len(first["Groups"]) == 1 and issued, (
        f"a one-group page of a two-group member should carry a token; got "
        f"{[g['GroupName'] for g in first['Groups']]!r} with token present={bool(issued)!r}"
    )
    second = idp.admin_list_groups_for_user(
        UserPoolId=pool_id, Username=member, Limit=1, NextToken=issued
    )
    seen = sorted(g["GroupName"] for g in first["Groups"] + second["Groups"])
    assert seen == sorted(groups) and "NextToken" not in second, (
        f"the issued token should page to the other group and end the listing; saw {seen!r}, "
        f"final token present={'NextToken' in second!r}"
    )

    at_limit = "x" * _MAX_TOKEN
    code, message = _refused(
        lambda: idp.admin_list_groups_for_user(
            UserPoolId=pool_id, Username=member, NextToken=at_limit
        )
    )
    assert (code, message) == (
        "InvalidParameterException",
        "Provided pagination token is invalid. Check the token and try your request again.",
    ), (
        f"a {_MAX_TOKEN}-character token passes the length bound and is judged as a token: got "
        f"{code!r} {_shorten(message)!r}"
    )

    for size in (_MAX_TOKEN + 1, _DOCUMENTED_MAX):
        over = "x" * size
        code, message = _refused(
            lambda t=over: idp.admin_list_groups_for_user(
                UserPoolId=pool_id, Username=member, NextToken=t
            )
        )
        want = (
            f"1 validation error detected: Value '{over}' at 'nextToken' failed to satisfy "
            f"constraint: Member must have length less than or equal to {_MAX_TOKEN}"
        )
        assert code == "InvalidParameterException" and message == want, (
            f"a {size}-character token: expected InvalidParameterException "
            f"{_shorten(want)!r}, got {code!r} {_shorten(message)!r}"
        )

    after = idp.admin_list_groups_for_user(UserPoolId=pool_id, Username=member)
    names = sorted(g["GroupName"] for g in after["Groups"])
    assert names == sorted(groups), (
        f"the member's groups after the refused pages should be unchanged: {names!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
