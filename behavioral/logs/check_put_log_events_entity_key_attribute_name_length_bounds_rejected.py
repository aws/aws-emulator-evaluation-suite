"""put-log-events-entity-key-attribute-name-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-log-events-entity-key-attribute-name-length-bounds-rejected"
GROUP = "representation"
SERVICES = ["logs"]

_KEY_BOUNDS_MESSAGE = (
    "1 validation error detected: Value at 'entity.keyAttributes' failed to satisfy constraint: "
    "Map keys must satisfy constraint: [Member must have length less than or equal to 32, "
    "Member must have length greater than or equal to 1]"
)


def _refused_with(call):
    """``(code, message)`` from a refused ``call``; an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected PutLogEvents to be refused, it returned {reply!r}")


def _read_stream(logs, group, stream, expected):
    """All stored messages, polled until ``expected`` are all present."""
    deadline = time.monotonic() + 60
    while True:
        got = [e["message"] for e in logs.get_log_events(
            logGroupName=group, logStreamName=stream, startFromHead=True)["events"]]
        if expected <= set(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"read {got!r}, never saw {sorted(expected - set(got))!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A keyAttributes name of 33 characters or of none refuses the PutLogEvents batch; an unknown
    32-character name passes the length bound, so the events land and only the entity is rejected.
    """
    logs = ctx.client("logs")
    # The SDK refuses the empty map key locally; without its validation the service decides.
    direct = ctx.client("logs", config=Config(parameter_validation=False, retries={"max_attempts": 1}))
    group = ctx.unique_name("sim2real-entkey-")
    stream = "key-name-bounds"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: logs.delete_log_group(logGroupName=group))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    base_keys = {"Type": "Service", "Name": group[-24:], "Environment": "check"}
    start = int(time.time() * 1000)

    def send(step, message, extra):
        return direct.put_log_events(
            logGroupName=group, logStreamName=stream,
            logEvents=[{"timestamp": start + step, "message": message}],
            entity={"keyAttributes": {**base_keys, **extra}},
        )

    known = send(0, "documented-keys", {})
    assert "rejectedEntityInfo" not in known, (
        f"Type/Name/Environment key attributes were rejected: {known.get('rejectedEntityInfo')!r}")

    at_limit = send(1, "name-of-32", {"Q" * 32: "v"})
    assert at_limit.get("rejectedEntityInfo") == {"errorType": "InvalidKeyAttributes"}, (
        f"an unknown 32-character key name should only reject the entity; "
        f"rejectedEntityInfo was {at_limit.get('rejectedEntityInfo')!r}")

    past_limit = _refused_with(lambda: send(2, "name-of-33", {"Q" * 33: "v"}))
    assert past_limit == ("InvalidParameterException", _KEY_BOUNDS_MESSAGE), (
        f"a 33-character key name was answered {past_limit!r}")

    blank = _refused_with(lambda: send(3, "name-of-zero", {"": "v"}))
    assert blank == ("InvalidParameterException", _KEY_BOUNDS_MESSAGE), (
        f"an empty key name was answered {blank!r}")

    landed = {"documented-keys", "name-of-32"}
    messages = _read_stream(logs, group, stream, landed)
    leaked = {"name-of-33", "name-of-zero"} & set(messages)
    assert not leaked, f"events from refused batches were stored: {sorted(leaked)!r}"
    assert sorted(messages) == sorted(landed), f"stream holds {messages!r}, expected {sorted(landed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
