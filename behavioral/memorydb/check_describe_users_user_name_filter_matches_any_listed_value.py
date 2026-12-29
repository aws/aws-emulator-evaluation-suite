"""describe-users-user-name-filter-matches-any-listed-value."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-users-user-name-filter-matches-any-listed-value"
GROUP = "users"
SERVICES = ["memorydb"]

_SECRET = "Plain-test-secret-0313-qrs"


def _filtered(mdb, values: list) -> list:
    """User names a user-name filter on ``values`` returns, paged one record at a time, in page order."""
    names, token = [], None
    for _ in range(len(values) + 5):
        args = {"Filters": [{"Name": "user-name", "Values": values}], "MaxResults": 1}
        if token:
            args["NextToken"] = token
        page = mdb.describe_users(**args)
        assert len(page["Users"]) <= 1, f"a MaxResults=1 page held {len(page['Users'])} users"
        names.extend(u["Name"] for u in page["Users"])
        token = page.get("NextToken")
        if not token:
            return names
    raise AssertionError(f"filtered paging over {len(values)} values still returned a token after {len(values) + 5} pages")


def _settled(mdb, values: list, want: set) -> list:
    """The filtered page sequence once its names equal ``want``, or the last read after a bounded poll."""
    got = []
    for _ in range(15):
        got = _filtered(mdb, values)
        if set(got) == want:
            return got
        time.sleep(2)
    return got


def _drop(mdb, name: str):
    """A cleanup deleting one user, waiting out a busy state with bounded backoff."""

    def undo() -> None:
        for attempt in range(10):
            try:
                mdb.delete_user(UserName=name)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "UserNotFoundFault":
                    return
                if code != "InvalidUserStateFault" or attempt == 9:
                    raise
            time.sleep(min(2 ** attempt, 30))

    return undo


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A user-name filter with several values, paged one record at a time, returns every user named by
    any value exactly once and no other, then ends without a token; a value naming no user adds
    nothing, and one naming only a missing user returns none.
    """
    mdb = ctx.client("memorydb")
    names = [ctx.unique_name(f"sim2real-duf{i}-").lower() for i in range(3)]
    for name in names:
        mdb.create_user(
            UserName=name,
            AuthenticationMode={"Type": "password", "Passwords": [_SECRET]},
            AccessString="on ~inv:* -@all +@read",
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_drop(mdb, name))
    ghost = ctx.unique_name("sim2real-dufx-").lower()

    wanted = {names[0], names[2]}
    got = _settled(mdb, [names[0], names[2], ghost], wanted)
    assert set(got) == wanted, f"a three-value filter returned {sorted(got)!r}, not the two existing named users"
    assert len(got) == len(wanted), f"the filtered pages repeated a user: {got!r}"

    single = _settled(mdb, [names[1]], {names[1]})
    assert single == [names[1]], f"a one-value filter returned {single!r}"

    none = _filtered(mdb, [ghost])
    assert none == [], f"a filter naming only a missing user returned {none!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
