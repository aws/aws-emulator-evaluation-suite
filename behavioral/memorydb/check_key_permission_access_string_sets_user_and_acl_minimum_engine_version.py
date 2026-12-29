"""key-permission-access-string-sets-user-and-acl-minimum-engine-version."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "key-permission-access-string-sets-user-and-acl-minimum-engine-version"
GROUP = "users"
SERVICES = ["memorydb"]

_SETTLE_S = 600.0
_PLAIN = "on ~* &* +@all"
_READ_ONLY_KEYS = "on %R~orders:* &* +@read"
_SECRET = "Plain-test-secret-0042-xyz"


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    budget = cap if left is None else max(5.0, min(cap, left - 120.0))
    return time.monotonic() + budget


def _settled_user(ctx, mdb, name: str, previous: str | None = None) -> dict:
    """The user once it is active and its stored access string is no longer ``previous``."""
    stop = _deadline(ctx, _SETTLE_S)
    while True:
        users = mdb.describe_users(UserName=name)["Users"]
        if users and users[0]["Status"] == "active" and users[0]["AccessString"] != previous:
            return users[0]
        if time.monotonic() > stop:
            raise AssertionError(f"user never settled active past {previous!r}: last read {users!r}")
        time.sleep(2)


def _settled_acl(ctx, mdb, name: str, version: str) -> dict:
    """The ACL once it is active and reports ``version`` as its minimum engine version."""
    stop = _deadline(ctx, _SETTLE_S)
    while True:
        acls = mdb.describe_acls(ACLName=name)["ACLs"]
        if acls and acls[0]["Status"] == "active" and acls[0].get("MinimumEngineVersion") == version:
            return acls[0]
        if time.monotonic() > stop:
            raise AssertionError(f"ACL never settled on minimum version {version!r}: last read {acls!r}")
        time.sleep(2)


def _remove(fn, gone: str, busy: str):
    """A cleanup that deletes once the resource leaves a busy state; ``gone`` means already deleted."""

    def undo() -> None:
        for attempt in range(10):
            try:
                fn()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == gone:
                    return
                if code != busy or attempt == 9:
                    raise
            time.sleep(min(2 ** attempt, 30))

    return undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A user whose access string grants read-only key permissions (%R~) requires engine 7.0, and an ACL
    holding it reports the highest member requirement; rewriting the string to plain key patterns
    lowers both back to 6.2.
    """
    mdb = ctx.client("memorydb")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    plain = ctx.unique_name("sim2real-mev-a-").lower()
    keyed = ctx.unique_name("sim2real-mev-b-").lower()
    acl = ctx.unique_name("sim2real-mev-acl-").lower()
    auth = {"Type": "password", "Passwords": [_SECRET]}

    mdb.create_user(UserName=plain, AuthenticationMode=auth, AccessString=_PLAIN, Tags=tag)
    ctx.on_cleanup(_remove(lambda: mdb.delete_user(UserName=plain), "UserNotFoundFault", "InvalidUserStateFault"))
    mdb.create_user(UserName=keyed, AuthenticationMode=auth, AccessString=_READ_ONLY_KEYS, Tags=tag)
    ctx.on_cleanup(_remove(lambda: mdb.delete_user(UserName=keyed), "UserNotFoundFault", "InvalidUserStateFault"))

    first = _settled_user(ctx, mdb, plain)
    assert first["MinimumEngineVersion"] == "6.2", (
        f"a user with plain key patterns requires {first['MinimumEngineVersion']!r}, not '6.2'"
    )
    second = _settled_user(ctx, mdb, keyed)
    assert second["AccessString"] == "on %R~orders:* &* -@all +@read", f"the keyed user stores {second['AccessString']!r}"
    assert second["MinimumEngineVersion"] == "7.0", (
        f"a user with %R~ key permissions requires {second['MinimumEngineVersion']!r}, not '7.0'"
    )

    mdb.create_acl(ACLName=acl, UserNames=[plain, keyed], Tags=tag)
    ctx.on_cleanup(_remove(lambda: mdb.delete_acl(ACLName=acl), "ACLNotFoundFault", "InvalidACLStateFault"))
    held = _settled_acl(ctx, mdb, acl, "7.0")
    assert sorted(held["UserNames"]) == sorted([plain, keyed]), f"ACL members read {held['UserNames']!r}"

    narrowed = "on ~orders:* &* +@read"
    mdb.update_user(UserName=keyed, AccessString=narrowed)
    lowered = _settled_user(ctx, mdb, keyed, second["AccessString"])
    assert lowered["AccessString"] == "on ~orders:* &* -@all +@read", f"the rewritten user stores {lowered['AccessString']!r}"
    assert lowered["MinimumEngineVersion"] == "6.2", (
        f"after dropping %R~ the user requires {lowered['MinimumEngineVersion']!r}, not '6.2'"
    )
    assert acl in lowered["ACLNames"], f"the rewritten user lists ACLs {lowered['ACLNames']!r}"
    relaxed = _settled_acl(ctx, mdb, acl, "6.2")
    assert sorted(relaxed["UserNames"]) == sorted([plain, keyed]), (
        f"rewriting a member's access string changed the ACL members to {relaxed['UserNames']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
