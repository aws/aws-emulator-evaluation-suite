"""stop-session-rejects-an-unknown-id-but-repeats-on-its-own-session."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-session-rejects-an-unknown-id-but-repeats-on-its-own-session"
GROUP = "telemetry-queries"
SERVICES = ["cloudwatchomni"]
_ID_SHAPE = re.compile(r"^[a-z0-9-]{1,64}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple:
    """(code, message) of the error ``call()`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _open_ids(cwo) -> set:
    ids, token = set(), None
    while True:
        page = cwo.list_telemetry_query_sessions(**({"nextToken": token} if token else {}))
        ids.update(s["sessionId"] for s in page["sessions"])
        token = page.get("nextToken")
        if not token:
            return ids


def _until_listed(ctx, cwo, session_id: str, present: bool) -> None:
    """Poll the open-session listing until ``session_id`` is (or is no longer) in it."""
    left = ctx.time_left()
    limit = 60.0 if left is None else max(1.0, min(60.0, left - 5.0))
    deadline = time.monotonic() + limit
    while (session_id in _open_ids(cwo)) != present:
        if time.monotonic() > deadline:
            state = "absent from" if present else "still in"
            raise AssertionError(f"the check's session was {state} the open sessions after {limit:.0f}s")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """StopTelemetryQuerySession answers ResourceNotFoundException for a session id never opened.

    A session the caller opened stops, and stopping it again succeeds; the unknown id never does.
    Reference: https://docs.aws.amazon.com/cloudwatch-omni/latest/APIReference/API_StopTelemetryQuerySession.html
    """
    cwo = ctx.client("cloudwatchomni")
    session = cwo.start_telemetry_query_session(
        sessionName=ctx.unique_name("sim2real-behav-cwo-stop-")
    )["sessionId"]
    ctx.on_cleanup(
        _teardown(
            lambda sid=session: cwo.stop_telemetry_query_session(sessionId=sid),
            "ResourceNotFoundException",
        )
    )
    assert isinstance(session, str) and _ID_SHAPE.match(session), (
        f"StartTelemetryQuerySession minted a sessionId of shape {type(session).__name__}"
        f" length {len(str(session))}, not 1-64 of [a-z0-9-]"
    )
    _until_listed(ctx, cwo, session, present=True)

    unknown = str(uuid.uuid4())
    got = _refusal(lambda: cwo.stop_telemetry_query_session(sessionId=unknown))
    assert got == ("ResourceNotFoundException", "The specified resource does not exist."), (
        f"stopping a session id never opened answered {got!r}"
    )
    assert session in _open_ids(cwo), "refusing an unknown id closed the check's own open session"

    first = cwo.stop_telemetry_query_session(sessionId=session)
    first.pop("ResponseMetadata", None)
    assert first == {}, f"stopping the open session answered {first!r}, expected an empty body"
    _until_listed(ctx, cwo, session, present=False)

    second = cwo.stop_telemetry_query_session(sessionId=session)
    second.pop("ResponseMetadata", None)
    assert second == {}, f"stopping the stopped session again answered {second!r}"

    got = _refusal(lambda: cwo.stop_telemetry_query_session(sessionId=unknown))
    assert got == ("ResourceNotFoundException", "The specified resource does not exist."), (
        f"after the own session stopped, the unknown id answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
