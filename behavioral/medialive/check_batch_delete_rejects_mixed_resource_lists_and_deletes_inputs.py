"""batch-delete-rejects-mixed-resource-lists-and-deletes-inputs."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-rejects-mixed-resource-lists-and-deletes-inputs"
GROUP = "bulk-vs-single"
SERVICES = ["medialive"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """BatchDelete refuses a request naming two resource kinds and deletes nothing; with one kind
    it reports every id Successful and the inputs go. The "exactly one non-empty list" rule is a
    cross-field constraint a fixed request/response transcript cannot express.
    """
    ml = ctx.client("medialive")
    sg = _security_group(ctx, ["10.0.0.0/32"], tags={"sim2real-check": CHECK})
    a, b = _pull_input(ctx, 1), _pull_input(ctx, 1)

    code, message = _error(lambda: ml.batch_delete(InputIds=[a["Id"]], InputSecurityGroupIds=[sg["Id"]]))
    expected = "Exactly one non-empty list of channel, multiplex, input, or input security group IDs is required"
    assert (code, message) == ("BadRequestException", expected), \
        f"a mixed BatchDelete raised {(code, message)!r}"
    states = (ml.describe_input(InputId=a["Id"])["State"],
              ml.describe_input_security_group(InputSecurityGroupId=sg["Id"])["State"])
    assert states == ("DETACHED", "IDLE"), f"the refused BatchDelete changed state: {states!r}"

    resp = ml.batch_delete(InputIds=[a["Id"], b["Id"]])
    ok = sorted(r["Id"] for r in resp.get("Successful") or [])
    assert ok == sorted([a["Id"], b["Id"]]), f"BatchDelete reported Successful={ok!r}"
    assert resp.get("Failed") == [], f"BatchDelete reported Failed={resp.get('Failed')!r}"
    for inp in (a, b):
        final = _poll(lambda i=inp: ml.describe_input(InputId=i["Id"]),
                      lambda d: d["State"] != "DELETING", deadline_s=120,
                      what=f"input {inp['Id']} deleted")
        assert final["State"] == "DELETED", f"input {inp['Id']} settled in {final['State']!r}"
    listed = {i["Id"] for i in _all(ctx, "list_inputs", "Inputs")}
    assert not listed & {a["Id"], b["Id"]}, f"batch-deleted inputs still listed: {listed & {a['Id'], b['Id']}!r}"


_TEARDOWN_DEADLINE_S = 300


def _poll(probe, done, *, deadline_s, interval_s=2.0, what="condition"):
    """probe() until done(result); return the result, or fail naming the last observation."""
    deadline = time.monotonic() + deadline_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {deadline_s}s; last saw {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """(error code, message) fn() raises. RAISES when the call succeeds: an emulator accepting what
    real AWS refuses is the signal."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded; real AWS refuses it. Response: {resp!r}")


def _delete_until_gone(what: str, delete, describe) -> None:
    """Delete, retrying ConflictException (a dependent is still being torn down) to a deadline,
    then wait until describe() reports DELETED. Raises on any other failure or non-convergence,
    so a teardown that cannot clean up is never reported as clean."""
    deadline = time.monotonic() + _TEARDOWN_DEADLINE_S
    while True:
        try:
            delete()
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "ConflictException":
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(f"{what}: still {code} after {_TEARDOWN_DEADLINE_S}s") from exc
        time.sleep(3)
    while True:
        try:
            if describe()["State"] == "DELETED":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} never reached DELETED within {_TEARDOWN_DEADLINE_S}s")
        time.sleep(2)


def _security_group(ctx, cidrs, tags=None) -> dict:
    ml = ctx.client("medialive")
    kwargs = {"WhitelistRules": [{"Cidr": c} for c in cidrs]}
    if tags:
        kwargs["Tags"] = tags
    sg = ml.create_input_security_group(**kwargs)["SecurityGroup"]
    ctx.on_cleanup(lambda: _delete_until_gone(
        f"input security group {sg['Id']}",
        lambda: ml.delete_input_security_group(InputSecurityGroupId=sg["Id"]),
        lambda: ml.describe_input_security_group(InputSecurityGroupId=sg["Id"])))
    return sg


def _track_input(ctx, inp: dict) -> dict:
    ml = ctx.client("medialive")
    ctx.on_cleanup(lambda: _delete_until_gone(
        f"input {inp['Id']}",
        lambda: ml.delete_input(InputId=inp["Id"]),
        lambda: ml.describe_input(InputId=inp["Id"])))
    return inp


def _pull_input(ctx, n: int = 1) -> dict:
    """A URL_PULL input: no security group, and its own (much larger) quota than push inputs."""
    inp = ctx.client("medialive").create_input(
        Name=ctx.unique_name("sim2real-ml-pull-"), Type="URL_PULL",
        Sources=[{"Url": f"https://example.com/sim2real/{i}/index.m3u8"} for i in range(n)],
        Tags={"sim2real-check": CHECK})["Input"]
    return _track_input(ctx, inp)


def _all(ctx, op: str, key: str) -> list:
    """Every item of a paginated MediaLive List*. The account may already hold other inputs."""
    out = []
    for page in ctx.client("medialive").get_paginator(op).paginate():
        out.extend(page.get(key) or [])
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
