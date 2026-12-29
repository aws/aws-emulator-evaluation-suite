"""update-user-malformed-access-string-rejected-and-grant-kept."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-user-malformed-access-string-rejected-and-grant-kept"
GROUP = "users"
SERVICES = ["memorydb"]

_SETTLE_S = 600.0
_GRANT = "on ~ledger:* &* +@read"
_GRANT_STORED = "on ~ledger:* &* -@all +@read"
_BROKEN = "on ~ledger:* &* +@read bogus-rule"
_NEIGHBOUR = "on ~ledger:* &* +@read +set"
_SECRET = "Plain-test-secret-0077-abc"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; an accepted call fails the check with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused and returned {answer!r}")


def _active(ctx, mdb, name: str, previous: str | None = None) -> dict:
    """The user once active with a stored access string other than ``previous``."""
    left = ctx.time_left()
    stop = time.monotonic() + (_SETTLE_S if left is None else max(5.0, min(_SETTLE_S, left - 120.0)))
    while True:
        found = mdb.describe_users(UserName=name)["Users"]
        if found and found[0]["Status"] == "active" and found[0]["AccessString"] != previous:
            return found[0]
        if time.monotonic() > stop:
            raise AssertionError(f"user did not settle active: last read {found!r}")
        time.sleep(2)


def _drop(mdb, name: str):
    """A cleanup deleting the user, waiting out a busy state with bounded backoff."""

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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateUser refuses an access string carrying a rule the ACL grammar does not define, and the
    user keeps its stored grant; a distinct valid access string that adds a +set rule is then accepted.
    """
    mdb = ctx.client("memorydb")
    name = ctx.unique_name("sim2real-uas-").lower()
    mdb.create_user(
        UserName=name,
        AuthenticationMode={"Type": "password", "Passwords": [_SECRET]},
        AccessString=_GRANT,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_drop(mdb, name))
    before = _active(ctx, mdb, name)
    assert before["AccessString"] == _GRANT_STORED, f"the new user stores {before['AccessString']!r}"

    code, message = _refusal(lambda: mdb.update_user(UserName=name, AccessString=_BROKEN))
    assert code == "InvalidParameterValueException", f"a stray access-string rule was refused with {code!r}"
    assert message == "The access-string is invalid.", f"the refusal message was {message!r}"

    kept = mdb.describe_users(UserName=name)["Users"][0]
    assert kept["AccessString"] == _GRANT_STORED, f"after the refusal the user stores {kept['AccessString']!r}"
    assert kept["Status"] == "active", f"after the refusal the user is {kept['Status']!r}"

    mdb.update_user(UserName=name, AccessString=_NEIGHBOUR)
    after = _active(ctx, mdb, name, _GRANT_STORED)
    assert after["AccessString"] == "on ~ledger:* &* -@all +@read +set", (
        f"the accepted neighbour is stored as {after['AccessString']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
