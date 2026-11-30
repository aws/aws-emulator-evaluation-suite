"""get-memory-record-other-namespace-rejected."""
from __future__ import annotations

import datetime as dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-memory-record-other-namespace-rejected"
GROUP = "namespace-scoping"
SERVICES = ["bedrock-agentcore"]

RECORD_ID = re.compile(r"mem-[a-zA-Z0-9_-]{36,46}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetMemoryRecord scoped by namespace returns the record only under the namespace it was stored
    in: another namespace reads as not found, and an unnormalized one is refused as invalid.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id = _memory_ready(ctx, control)

    text = "the delivery window is Tuesday morning"
    made = data.batch_create_memory_records(
        memoryId=memory_id,
        records=[{"requestIdentifier": "scoped", "namespaces": ["/sim2real/alpha/"],
                  "content": {"text": text}, "timestamp": dt.datetime.now(dt.timezone.utc)}],
    )
    assert made["failedRecords"] == [], f"setup record was refused: {made['failedRecords']!r}"
    record_id = made["successfulRecords"][0]["memoryRecordId"]
    assert RECORD_ID.fullmatch(record_id), (
        f"stored record id of length {len(record_id)} is not mem- followed by 36 to 46 of [a-zA-Z0-9_-]"
    )

    def read(**scope):
        return data.get_memory_record(memoryId=memory_id, memoryRecordId=record_id, **scope)

    home = _poll(lambda: _maybe(lambda: read(namespace="/sim2real/alpha/")),
                 lambda r: r is not None, what="scoped read")
    assert home["memoryRecord"]["content"]["text"] == text, f"scoped read returned {home!r}"
    assert home["memoryRecord"]["namespaces"] == ["/sim2real/alpha/"], (
        f"stored namespaces were {home['memoryRecord']['namespaces']!r}"
    )

    for label, scope in (("another", "/sim2real/beta/"), ("the parent", "/sim2real/")):
        code, message = _refusal(lambda ns=scope: read(namespace=ns))
        assert code == "ResourceNotFoundException", f"a read under {label} namespace answered {code!r}"
        assert message.startswith("The memory record ") and message.endswith(" was not found"), (
            f"a read under {label} namespace was refused with message {message!r}"
        )

    code, message = _refusal(lambda: read(namespace="sim2real/alpha"))
    assert code == "ValidationException", f"an unnormalized namespace answered {code!r}"
    assert (message.startswith("namespace 'sim2real/alpha' is not normalized.")
            and message.endswith(" Use one leading and one trailing '/'.")), (
        f"an unnormalized namespace was refused with message {message!r}"
    )

    again = read()
    assert again["memoryRecord"]["content"]["text"] == text, (
        f"the record changed after the refused reads: {again!r}"
    )


def _maybe(call):
    """The call's answer, or None while the record is not yet visible."""
    try:
        return call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _refusal(call):
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _memory_ready(ctx, control):
    """A strategy-free memory of the check's own, deleted at cleanup, once it reads ACTIVE."""
    name = "sim2real_" + ctx.unique_name("g").replace("-", "_")
    memory_id = control.create_memory(
        name=name, eventExpiryDuration=3, tags={"sim2real": CHECK}
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _drop(control, mid))
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", memory_id), (
        f"memory id of length {len(memory_id)} is not the memory name, a hyphen and ten alphanumerics"
    )
    _poll(lambda: control.get_memory(memoryId=memory_id)["memory"]["status"],
          lambda s: s == "ACTIVE", what="memory status", budget_s=_budget_s(ctx, 420))
    return memory_id


def _drop(control, memory_id):
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _budget_s(ctx, cap):
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 30.0))


def _poll(read, done, *, what, budget_s=60.0):
    """Read until done(value) holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never converged in {budget_s:.0f}s; last {value!r}")
        time.sleep(2)
        value = read()
    return value


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
