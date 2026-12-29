"""bucket-unknown-versioning-and-bundle-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-unknown-versioning-and-bundle-rejected"
GROUP = "validation"
SERVICES = ["lightsail"]

_BUNDLE = "small_1_0"
_BUSY = "A conflicting conditional operation is currently in progress against this resource. Please try again later."


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an accepted call raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 60.0))


def _while_busy(fn, attempts: int = 10):
    """Call ``fn``, re-sending only while the new bucket still answers that it is busy."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != ("InvalidInputException", _BUSY):
                raise
            if attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError("unreachable")


def _bucket(ls, name: str) -> dict:
    found = ls.get_buckets(bucketName=name)["buckets"]
    assert [b["name"] for b in found] == [name], f"GetBuckets for {name!r} answered {found!r}"
    return found[0]


def _drop_bucket(ls, name: str, budget_s: float) -> None:
    try:
        _while_busy(lambda: ls.delete_bucket(bucketName=name, forceDelete=True))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ls.get_buckets(bucketName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        assert time.monotonic() < deadline, f"bucket {name!r} still listed {budget_s:.0f}s after its delete"
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A bucket refuses an unknown versioning value and an unknown bundle id, each naming the value,
    and keeps its versioning and bundle; the legal value Enabled is then accepted and reads back.
    """
    ls = ctx.client("lightsail")
    name = ctx.unique_name("sim2real-behav-lsver-").lower()

    created = ls.create_bucket(
        bucketName=name, bundleId=_BUNDLE, tags=[{"key": "sim2real", "value": CHECK}]
    )
    ctx.on_cleanup(lambda n=name: _drop_bucket(ls, n, _cap(ctx, 240.0)))
    assert created["bucket"]["objectVersioning"] == "NeverEnabled", (
        f"a new bucket reported versioning {created['bucket']['objectVersioning']!r}"
    )

    got = _refusal(lambda: ls.update_bucket(bucketName=name, versioning="Paused"))
    assert got == ("InvalidInputException", "The versioning Paused you provided is not valid."), (
        f"UpdateBucket with versioning 'Paused' was refused with {got!r}"
    )
    got = _refusal(lambda: ls.update_bucket_bundle(bucketName=name, bundleId="sim2real_9_9"))
    assert got == ("InvalidInputException", "The bundle id sim2real_9_9 you provided is not valid."), (
        f"UpdateBucketBundle with an unknown bundle id was refused with {got!r}"
    )

    after = _bucket(ls, name)
    kept = (after["objectVersioning"], after["bundleId"])
    assert kept == ("NeverEnabled", _BUNDLE), f"after both refusals the bucket reads {kept!r}"

    updated = _while_busy(lambda: ls.update_bucket(bucketName=name, versioning="Enabled"))
    kinds = [(o["operationType"], o["resourceName"]) for o in updated["operations"]]
    assert kinds == [("UpdateBucket", name)], f"UpdateBucket answered operations {kinds!r}"

    deadline = time.monotonic() + _cap(ctx, 120.0)
    while (state := _bucket(ls, name))["objectVersioning"] != "Enabled":
        assert time.monotonic() < deadline, f"versioning still reads {state['objectVersioning']!r}"
        time.sleep(2.0)
    assert state["bundleId"] == _BUNDLE, f"enabling versioning changed the bundle to {state['bundleId']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
