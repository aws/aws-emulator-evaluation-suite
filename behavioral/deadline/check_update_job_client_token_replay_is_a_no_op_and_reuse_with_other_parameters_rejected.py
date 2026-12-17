"""update-job-client-token-replay-is-a-no-op-and-reuse-with-other-parameters-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-job-client-token-replay-is-a-no-op-and-reuse-with-other-parameters-rejected"
GROUP = "idempotency"
SERVICES = ["deadline"]


def _single_task_job() -> str:
    return json.dumps({
        "specificationVersion": "jobtemplate-2023-09",
        "name": "token-replay",
        "steps": [{
            "name": "only",
            "script": {"actions": {"onRun": {"command": "/bin/true"}}},
        }],
    })


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo`` and raises on anything but a not-found answer."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_log_group(logs, name: str, budget_s: float = 90.0) -> None:
    """Delete a service-made log group until three consecutive reads miss it."""
    stop = time.monotonic() + budget_s
    misses = 0
    while misses < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name} still reappearing after {budget_s}s")
            time.sleep(2)


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(10.0, min(want_s, left - 45.0))


def _until(ctx, read, ok, what: str, want_s: float = 120.0):
    """Poll ``read`` until ``ok`` holds on its value; raise with the last value otherwise."""
    stop = time.monotonic() + _cap(ctx, want_s)
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not hold; last read {seen!r}")
        time.sleep(2)


def _past_conflict(call):
    """Send ``call``, waiting out a busy-resource ConflictException up to ten attempts."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 15))


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")


def _close_job(dl, farm_id: str, queue_id: str, job_id: str) -> None:
    ids = {"farmId": farm_id, "queueId": queue_id, "jobId": job_id}
    _past_conflict(lambda: dl.update_job(targetTaskRunStatus="CANCELED", **ids))
    _past_conflict(lambda: dl.update_job(lifecycleStatus="ARCHIVED", **ids))


def _body(resp: dict) -> dict:
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _held(dl, ids: dict) -> list:
    """Three reads of the job's (priority, updatedAt), two seconds apart."""
    out = []
    for n in range(3):
        job = dl.get_job(**ids)
        out.append((job["priority"], job.get("updatedAt")))
        if n < 2:
            time.sleep(2)
    return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateJob resent with its client token and the same parameters succeeds without touching
    the job again, the token with other parameters is refused and changes nothing, and an update
    under a fresh token still applies.
    """
    dl = ctx.client("deadline")
    logs = ctx.client("logs")
    marker = {"sim2real": CHECK}

    farm_id = dl.create_farm(displayName=ctx.unique_name("sim2real-farm-"), tags=marker)["farmId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))
    assert re.fullmatch(r"farm-[0-9a-f]{32}", farm_id), f"CreateFarm returned farmId {farm_id!r}"
    queue_id = dl.create_queue(
        farmId=farm_id, displayName=ctx.unique_name("sim2real-queue-"), tags=marker
    )["queueId"]
    assert re.fullmatch(r"queue-[0-9a-f]{32}", queue_id), (
        f"CreateQueue returned queueId {queue_id!r}"
    )
    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/deadline/{farm_id}/{queue_id}"))
    ctx.on_cleanup(_teardown(
        lambda: dl.delete_queue(farmId=farm_id, queueId=queue_id), "ResourceNotFoundException"
    ))

    job_id = dl.create_job(
        farmId=farm_id, queueId=queue_id, priority=40, targetTaskRunStatus="SUSPENDED",
        template=_single_task_job(), templateType="JSON",
    )["jobId"]
    ctx.on_cleanup(_teardown(
        lambda: _close_job(dl, farm_id, queue_id, job_id), "ResourceNotFoundException"
    ))
    assert re.fullmatch(r"job-[0-9a-f]{32}", job_id), f"CreateJob returned jobId {job_id!r}"
    ids = {"farmId": farm_id, "queueId": queue_id, "jobId": job_id}
    _until(ctx, lambda: dl.get_job(**ids)["lifecycleStatus"],
           lambda s: s == "CREATE_COMPLETE", "job lifecycleStatus CREATE_COMPLETE")

    token = str(uuid.uuid4())
    first = _past_conflict(lambda: dl.update_job(clientToken=token, priority=61, **ids))
    assert _body(first) == {}, f"UpdateJob answered {_body(first)!r}, expected an empty body"
    applied = _until(ctx, lambda: dl.get_job(**ids),
                     lambda j: j["priority"] == 61 and j.get("updatedAt") is not None,
                     "priority 61 and an updatedAt after the first update")
    stamp = applied["updatedAt"]

    replay = _past_conflict(lambda: dl.update_job(clientToken=token, priority=61, **ids))
    assert _body(replay) == _body(first), (
        f"the replay answered {_body(replay)!r}, the first call {_body(first)!r}"
    )
    seen = _held(dl, ids)
    assert seen == [(61, stamp)] * 3, (
        f"after the replay the job read {seen!r}; expected priority 61 and updatedAt {stamp!r} "
        "unchanged, as the replay is not a second update"
    )

    got = _refusal(lambda: dl.update_job(clientToken=token, priority=83, **ids))
    assert got == (
        "ValidationException",
        f"Request of UpdateJob with client token {token} is not valid. Either specify the "
        "request with the original parameters or use a different client token.",
    ), f"reusing the token with another priority answered {got!r}"
    seen = _held(dl, ids)
    assert seen == [(61, stamp)] * 3, (
        f"after the refused reuse the job read {seen!r}; expected (61, {stamp!r}) unchanged"
    )

    again = _past_conflict(lambda: dl.update_job(clientToken=token, priority=61, **ids))
    assert _body(again) == {}, f"the original request resent answered {_body(again)!r}"

    fresh = str(uuid.uuid4())
    _past_conflict(lambda: dl.update_job(clientToken=fresh, priority=72, **ids))
    moved = _until(ctx, lambda: dl.get_job(**ids), lambda j: j["priority"] == 72,
                   "priority 72 after an update under a fresh token")
    assert moved.get("updatedAt") is not None and moved["updatedAt"] > stamp, (
        f"an update under a fresh token left updatedAt at {moved.get('updatedAt')!r}, "
        f"not after {stamp!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
