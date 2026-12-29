"""create-user-unknown-key-permission-letter-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-user-unknown-key-permission-letter-rejected"
GROUP = "users"
SERVICES = ["memorydb"]

_SECRET = "Plain-test-secret-0519-jkl"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; an accepted call fails the check with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused and returned {answer!r}")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateUser refuses a key permission selector with a letter other than R or W (%X~) and creates
    no user; the same request with %RW~ creates the user, stored as the plain ~ pattern it equals
    while still requiring engine 7.0.
    """
    mdb = ctx.client("memorydb")
    auth = {"Type": "password", "Passwords": [_SECRET]}
    label = [{"Key": "sim2real", "Value": CHECK}]
    refused = ctx.unique_name("sim2real-kpx-").lower()

    # Registered before the call: a target that wrongly accepts the request has made a user to remove.
    ctx.on_cleanup(_drop(mdb, refused))
    code, message = _refusal(
        lambda: mdb.create_user(UserName=refused, AuthenticationMode=auth, AccessString="on %X~cart:* +@all", Tags=label)
    )
    assert code == "InvalidParameterValueException", f"the %X~ selector was refused with {code!r}"
    assert message == "The access-string is invalid.", f"the refusal message was {message!r}"
    missing, why = _refusal(lambda: mdb.describe_users(UserName=refused))
    assert missing == "UserNotFoundFault", f"reading the refused user gave {missing!r}"
    assert why == f"User {refused} not found.", f"the refused user's read said {why!r}"

    accepted = ctx.unique_name("sim2real-kprw-").lower()
    made = mdb.create_user(UserName=accepted, AuthenticationMode=auth, AccessString="on %RW~cart:* +@all", Tags=label)
    ctx.on_cleanup(_drop(mdb, accepted))
    stored = None
    for _ in range(15):
        found = mdb.describe_users(UserName=accepted)["Users"]
        if found and found[0]["Status"] == "active":
            stored = found[0]
            break
        time.sleep(2)
    assert stored is not None, f"the accepted user never read back active; create answered {made['User']['Status']!r}"
    assert stored["AccessString"] == "on ~cart:* resetchannels +@all", (
        f"the %RW~ user is stored as {stored['AccessString']!r}"
    )
    assert stored["MinimumEngineVersion"] == "7.0", f"the %RW~ user requires {stored['MinimumEngineVersion']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
