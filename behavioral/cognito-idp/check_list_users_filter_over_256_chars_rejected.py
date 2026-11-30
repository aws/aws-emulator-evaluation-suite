"""list-users-filter-over-256-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-users-filter-over-256-chars-rejected"
GROUP = "user-search"
SERVICES = ["cognito-idp"]

FILTER_MAX = 256


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {sorted(got)!r}")


def _long_mailbox(tail: str, total: int) -> str:
    """An address of exactly ``total`` characters at a subdomain of example.com."""
    head = "q" * 60 + "@" + "r" * 60 + "." + "s" * 60 + "."
    end = "." + tail + ".example.com"
    return head + "t" * (total - len(head) - len(end)) + end


def _usernames(idp, pool_id: str, search: str) -> list[str]:
    names: list[str] = []
    for page in idp.get_paginator("list_users").paginate(UserPoolId=pool_id, Filter=search):
        names.extend(u["Username"] for u in page["Users"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListUsers serves a 256-character Filter, matching only the user it names, and refuses a
    257-character Filter as a length violation.
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-ufilter-"),
        UserPoolTier="LITE",
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    wrapper = len('email = ""')
    mailboxes = {
        "target": _long_mailbox("one", FILTER_MAX - wrapper),
        "decoy": _long_mailbox("two", FILTER_MAX - wrapper),
    }
    names = {}
    for role, mail in mailboxes.items():
        name = ctx.unique_name(f"sim2real-{role}-")
        idp.admin_create_user(
            UserPoolId=pool_id,
            Username=name,
            MessageAction="SUPPRESS",
            UserAttributes=[{"Name": "email", "Value": mail}],
        )
        ctx.on_cleanup(_teardown(
            lambda n=name: idp.admin_delete_user(UserPoolId=pool_id, Username=n),
            "UserNotFoundException"))
        names[role] = name

    at_limit = f'email = "{mailboxes["target"]}"'
    assert len(at_limit) == FILTER_MAX, f"the at-limit filter is {len(at_limit)} characters"
    found = _usernames(idp, pool_id, at_limit)
    assert found == [names["target"]], (
        f"a {FILTER_MAX}-character email filter matched {len(found)} user(s); "
        f"target matched: {names['target'] in found}, decoy matched: {names['decoy'] in found}")

    everyone = _usernames(idp, pool_id, "")
    assert sorted(everyone) == sorted(names.values()), (
        f"an empty Filter listed {len(everyone)} user(s), expected both users of the pool")

    over = f'email = "x{mailboxes["target"]}"'
    code, message = _refusal(lambda: idp.list_users(UserPoolId=pool_id, Filter=over))
    assert (code, message) == (
        "InvalidParameterException",
        f"1 validation error detected: Value '{over}' at 'filter' failed to satisfy constraint: "
        f"Member must have length less than or equal to {FILTER_MAX}",
    ), f"a {len(over)}-character Filter gave {code!r}: {message[:200]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
