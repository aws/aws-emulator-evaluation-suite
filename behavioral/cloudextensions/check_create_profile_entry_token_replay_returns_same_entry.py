"""create-profile-entry-token-replay-returns-same-entry."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-profile-entry-token-replay-returns-same-entry"
GROUP = "idempotency"
SERVICES = ["cloudextensions"]

_GONE = "ResourceNotFoundException"
_SAME = ("id", "arn", "name", "profileId", "extensionId", "createdAt", "description")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """``(code, message, response)`` of the error ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message"), exc.response
    raise AssertionError(f"expected a refusal, but the call succeeded: {out!r}")


def _settled(read, ok, what: str, ctx):
    """Poll ``read()`` until ``ok(result)``; raise naming ``what`` when the budget runs out."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(60.0, max(left - 20, 5.0)) if left is not None else 60.0)
    while True:
        result = read()
        if ok(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}; last read was {result!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateProfileEntry replayed with its client token and identical parameters returns the
    first entry again and creates no second one; the same binding under a new token is refused.
    """
    cx = ctx.client("cloudextensions")
    name = ctx.unique_name("sim2real-cx-")

    made = cx.create_profile(name=name, tags={"sim2real": CHECK})
    pid = made["id"]
    ctx.on_cleanup(_teardown(lambda p=pid: cx.delete_profile(identifier=p), _GONE))
    assert re.match(r"^[a-z0-9]{10,63}$", pid), f"profile id has shape {pid!r}"

    request = {
        "profileIdentifier": pid,
        "extensionIdentifier": "aws:parameterstore",
        "approve": ["parameterStoreRead"],
        "description": "Reads parameters for the order intake service",
        "clientToken": str(uuid.uuid4()),
        "tags": {"sim2real": CHECK},
    }
    first = cx.create_profile_entry(**request)
    eid = first["id"]
    ctx.on_cleanup(
        _teardown(lambda e=eid: cx.delete_profile_entry(profileIdentifier=pid, identifier=e), _GONE)
    )
    assert re.match(r"^[a-z0-9]{10,63}$", eid), f"entry id has shape {eid!r}"
    assert re.match(
        rf"^arn:aws[a-z-]*:cloudextensions:{re.escape(ctx.region)}:{ctx.account}:[a-z]+/\S+$",
        first["arn"],
    ), f"entry ARN has shape {first['arn']!r}"

    replay = cx.create_profile_entry(**request)
    ctx.on_cleanup(
        _teardown(
            lambda e=replay["id"]: cx.delete_profile_entry(profileIdentifier=pid, identifier=e),
            _GONE,
        )
    )
    differing = {k: (first.get(k), replay.get(k)) for k in _SAME if first.get(k) != replay.get(k)}
    assert not differing, f"the replay answered differently from the first create: {differing!r}"
    assert replay["ResponseMetadata"]["HTTPStatusCode"] == 201, (
        f"the replay answered HTTP {replay['ResponseMetadata']['HTTPStatusCode']!r}"
    )

    listed = _settled(
        lambda: cx.list_profile_entries(profileIdentifier=pid)["items"],
        lambda items: any(e["id"] == eid for e in items),
        "the created entry never appeared in ListProfileEntries",
        ctx,
    )
    assert [e["id"] for e in listed] == [eid], (
        f"the profile lists {len(listed)} entries after a create and its replay"
    )
    count = _settled(
        lambda: cx.get_profile(identifier=pid)["entryCount"],
        lambda n: n == 1,
        "GetProfile never reported one entry",
        ctx,
    )
    assert count == 1, f"GetProfile reports {count!r} entries"

    fresh = dict(request, clientToken=str(uuid.uuid4()))
    code, msg, resp = _refused(lambda: cx.create_profile_entry(**fresh))
    assert (code, msg) == ("ConflictException", "Conflicting request"), (
        f"the same binding under a new token gave {(code, msg)!r}"
    )
    held = {
        "dependency": "ProfileEntry",
        "identifier": eid,
        "problem": "EXTENSION_ALREADY_IN_PROFILE",
    }
    assert resp.get("conflict") == {"dependencyState": held}, (
        f"the conflict detail is {resp.get('conflict')!r}, expected the existing entry"
    )
    after = cx.list_profile_entries(profileIdentifier=pid)["items"]
    assert [e["id"] for e in after] == [eid], f"the refused create left {len(after)} entries"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
