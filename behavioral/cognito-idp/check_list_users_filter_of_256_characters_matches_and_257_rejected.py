"""list-users-filter-of-256-characters-matches-and-257-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-users-filter-of-256-characters-matches-and-257-rejected"
GROUP = "limits"
SERVICES = ["cognito-idp"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _matches(idp, pool_id: str, expr: str) -> list[str]:
    """Every username ListUsers returns for ``expr``, across pages."""
    out: list[str] = []
    for page in idp.get_paginator("list_users").paginate(UserPoolId=pool_id, Filter=expr):
        out.extend(u["Username"] for u in page["Users"])
    return sorted(out)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A ListUsers filter of exactly 256 characters is evaluated and returns only the user whose
    attribute equals it; a 257-character filter is refused rather than truncated or ignored.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-fltlen-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    template = 'preferred_username = "{}"'
    width = 256 - len(template.format(""))
    target = ("q" * width)
    sibling = target[:-1] + "r"
    owner = ctx.unique_name("sim2real-fa-")
    other = ctx.unique_name("sim2real-fb-")
    for name, value in ((owner, target), (other, sibling)):
        idp.admin_create_user(
            UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS",
            UserAttributes=[{"Name": "preferred_username", "Value": value}],
        )

    at_limit = template.format(target)
    assert len(at_limit) == 256, f"built a {len(at_limit)}-character filter, wanted 256"
    deadline = time.monotonic() + 60
    while True:
        got = _matches(idp, pool_id, at_limit)
        if got:
            break
        assert time.monotonic() < deadline, "the 256-character filter never matched its user"
        time.sleep(2)
    assert got == [owner], f"the 256-character filter returned {len(got)} user(s): {got!r}"

    # A prefix filter on the shared stem sees both users, so the filter really is evaluated.
    both = _matches(idp, pool_id, 'preferred_username ^= "{}"'.format(target[:-1]))
    assert both == sorted([owner, other]), f"the prefix filter returned {both!r}"

    over = template.format(target + "q")
    assert len(over) == 257
    code, msg = _refusal(lambda: idp.list_users(UserPoolId=pool_id, Filter=over))
    assert (code, msg) == (
        "InvalidParameterException",
        f"1 validation error detected: Value '{over}' at 'filter' failed to satisfy constraint: "
        "Member must have length less than or equal to 256",
    ), f"a 257-character filter gave {(code, msg)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
