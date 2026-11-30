"""put-log-events-entity-attribute-key-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-log-events-entity-attribute-key-length-bounds-rejected"
GROUP = "representation"
SERVICES = ["logs"]

_KEY_BOUND = (
    "1 validation error detected: Value at 'entity.attributes' failed to satisfy constraint: "
    "Map keys must satisfy constraint: [Member must have length less than or equal to 256, "
    "Member must have length greater than or equal to 1]"
)


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call):
    """``(code, message)`` of the refusal ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"PutLogEvents accepted a batch it should refuse: {answer!r}")


def _messages(logs, group, stream):
    """Every message stored in ``stream``, oldest first, across all pages."""
    seen, token = [], None
    while True:
        kwargs = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
        if token:
            kwargs["nextToken"] = token
        page = logs.get_log_events(**kwargs)
        seen.extend(e["message"] for e in page["events"])
        if not page["events"] or page.get("nextForwardToken") == token:
            return seen
        token = page["nextForwardToken"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An entity attribute key of 257 characters or of none refuses the whole PutLogEvents batch;
    keys of 1 and 256 characters pass, their events stored and an unrecognised key's entity
    reported invalid, while the documented Host keyword is accepted with its entity.
    """
    logs = ctx.client("logs")
    # The SDK enforces the lower bound itself; without its validation the empty key reaches AWS.
    raw = ctx.client("logs", config=Config(parameter_validation=False, retries={"max_attempts": 1}))
    group = ctx.unique_name("sim2real-entkey-")
    stream = "key-bounds"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    who = {"Type": "Service", "Name": "orders-api", "Environment": "staging"}
    base = int(time.time() * 1000)

    def send(offset, message, key):
        return raw.put_log_events(
            logGroupName=group, logStreamName=stream,
            logEvents=[{"timestamp": base + offset, "message": message}],
            entity={"keyAttributes": who, "attributes": {key: "v"}},
        )

    # Only documented keywords make the entity valid; any key within the bound still stores events.
    unknown = {"errorType": "InvalidAttributes"}
    one = send(0, "key-len-1", "k")
    assert one.get("rejectedEntityInfo") == unknown, (
        f"a 1-character unrecognised key gave rejectedEntityInfo {one.get('rejectedEntityInfo')!r}")

    widest = send(1, "key-len-256", "k" * 256)
    assert widest.get("rejectedEntityInfo") == unknown, (
        f"a 256-character unrecognised key gave rejectedEntityInfo "
        f"{widest.get('rejectedEntityInfo')!r}")

    over = _refused(lambda: send(2, "key-len-257", "k" * 257))
    assert over == ("InvalidParameterException", _KEY_BOUND), (
        f"a 257-character attribute key was answered {over!r}")

    empty = _refused(lambda: send(3, "key-len-0", ""))
    assert empty == ("InvalidParameterException", _KEY_BOUND), (
        f"an empty attribute key was answered {empty!r}")

    later = send(4, "key-host", "Host")
    assert "rejectedEntityInfo" not in later, (
        f"the documented Host keyword rejected the entity: {later.get('rejectedEntityInfo')!r}")

    accepted = ["key-len-1", "key-len-256", "key-host"]
    refused = {"key-len-257", "key-len-0"}
    deadline = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 60))
    started = time.monotonic()
    while True:
        stored = _messages(logs, group, stream)
        if set(accepted) <= set(stored):
            break
        assert time.monotonic() < deadline, (
            f"stream holds {stored!r}; accepted events {sorted(set(accepted) - set(stored))!r} "
            f"never became readable")
        time.sleep(2)
    # Hold the absence over a window longer than the accepted events took to appear.
    window_end = time.monotonic() + max(10.0, 3 * (time.monotonic() - started))
    leaked = set()
    while True:
        stored = _messages(logs, group, stream)
        leaked |= refused & set(stored)
        if time.monotonic() >= window_end or _time_left(ctx) < 45:
            break
        time.sleep(2)
    assert not leaked, f"events of refused batches were stored: {sorted(leaked)!r}"
    assert stored == accepted, f"stream holds {stored!r}, expected exactly {accepted!r} in order"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
