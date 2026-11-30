"""batch-get-traces-one-malformed-id-refuses-the-whole-batch."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-traces-one-malformed-id-refuses-the-whole-batch"
GROUP = "trace-read-partial-batch"
SERVICES = ["xray"]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an answer instead is a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the batch to be refused, but it was answered: {answer!r}")


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """One malformed trace id refuses the whole BatchGetTraces call, wherever it sits, instead of
    being listed beside its stored sibling; the sibling alone, or beside an unstored id, reads back.
    """
    xr = ctx.client("xray")
    now = int(time.time())
    stored = f"1-{now:08x}-{secrets.token_hex(12)}"
    unstored = f"1-{now:08x}-{secrets.token_hex(12)}"
    # The random part is one hex digit short of the 24 the format requires.
    malformed = f"1-{now:08x}-{secrets.token_hex(12)[:23]}"

    put = xr.put_trace_segments(TraceSegmentDocuments=[json.dumps({
        "id": secrets.token_hex(8), "name": "batch-sibling", "trace_id": stored,
        "start_time": now - 1.5, "end_time": now - 1.0,
    })])
    assert put.get("UnprocessedTraceSegments", []) == [], f"the segment was refused: {put!r}"

    timeout_s = _budget_s(ctx, 120.0, 60.0)
    deadline = time.monotonic() + timeout_s
    while True:
        alone = xr.batch_get_traces(TraceIds=[stored])
        if alone.get("Traces"):
            break
        if time.monotonic() >= deadline:
            if timeout_s < 120.0:
                raise TimeoutError(
                    "the stored trace never read back: the run budget ended first; not graded"
                )
            raise AssertionError(f"the stored trace never read back: {alone!r}")
        time.sleep(2.0)

    for where, ids in (("after", [stored, malformed]), ("before", [malformed, stored])):
        code, message = _refusal(lambda ids=ids: xr.batch_get_traces(TraceIds=ids))
        assert code == "InvalidRequestException", (
            f"malformed id {where} the stored one: code {code!r}, want 'InvalidRequestException'"
        )
        assert (
            message.startswith("Invalid trace id ")
            and message.endswith(": incorrect id format")
            and malformed in message
        ), (
            f"malformed id {where} the stored one: message {message!r}, want "
            f"'Invalid trace id <the malformed id>: incorrect id format'"
        )

    control = xr.batch_get_traces(TraceIds=[stored, unstored])
    assert [t["Id"] for t in control.get("Traces", [])] == [stored], (
        f"replacing the malformed id with a well-formed one must return the stored trace, "
        f"got {control.get('Traces')!r}"
    )
    assert control.get("UnprocessedTraceIds", []) == [], (
        f"no id of the corrected batch is unprocessed, got {control.get('UnprocessedTraceIds')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
