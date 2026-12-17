"""put-trace-segments-null-entry-reported-as-missing-content-beside-ingested-siblings."""
from __future__ import annotations

import json
import secrets
import time

from botocore.config import Config

from behavioral_harness import tags

CHECK = "put-trace-segments-null-entry-reported-as-missing-content-beside-ingested-siblings"
GROUP = "partial-failure"
SERVICES = ["xray"]


def _new_trace_id(epoch: float) -> str:
    """An X-Ray trace id: version 1, 8 hex digits of epoch seconds, 24 random hex digits."""
    return f"1-{int(epoch):08x}-{secrets.token_hex(12)}"


def _segment(name: str, trace_id: str, began: float) -> tuple[str, str]:
    """A closed segment document and its 16-hex-digit id."""
    seg_id = secrets.token_hex(8)
    body = {
        "name": name,
        "id": seg_id,
        "trace_id": trace_id,
        "start_time": round(began, 3),
        "end_time": round(began + 0.25, 3),
    }
    return seg_id, json.dumps(body)


def _segments_by_trace(xray, trace_ids: list[str], *, budget_s: float) -> dict:
    """Poll BatchGetTraces until every trace id answers with a segment; map trace id -> segments."""
    deadline = time.monotonic() + budget_s
    found: dict = {}
    while True:
        answer = xray.batch_get_traces(TraceIds=trace_ids)
        found = {t["Id"]: t["Segments"] for t in answer["Traces"] if t.get("Segments")}
        if set(found) == set(trace_ids):
            return found
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"after {budget_s:.0f}s BatchGetTraces returned segments for {len(found)} of "
                f"{len(trace_ids)} accepted traces"
            )
        # Ingested segments become readable after a short processing delay.
        time.sleep(2.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A null entry between two well-formed documents is answered as one MissingContent entry with
    no Id inside a 200, and both documents around it are ingested as their own traces."""
    xray = ctx.client("xray")
    # The SDK refuses a null list member locally; the service is what must answer it.
    raw = ctx.client("xray", config=Config(parameter_validation=False))
    # The SDK drops a JSON null member while parsing, so the answer's own body is read as sent.
    bodies: list[bytes] = []
    raw.meta.events.register(
        "after-call.xray.PutTraceSegments",
        lambda http_response, **_: bodies.append(http_response.content),
    )
    name = ctx.unique_name("sim2real-behav-xray-null-")
    began = time.time() - 3

    first_trace, second_trace = _new_trace_id(began), _new_trace_id(began)
    first_id, first_doc = _segment(name, first_trace, began)
    second_id, second_doc = _segment(name, second_trace, began)

    answer = raw.put_trace_segments(TraceSegmentDocuments=[first_doc, None, second_doc])
    assert len(bodies) == 1, f"expected one PutTraceSegments answer body, captured {len(bodies)}"
    sent_entries = json.loads(bodies[0]).get("UnprocessedTraceSegments")
    assert isinstance(sent_entries, list) and len(sent_entries) == 1, (
        f"expected the answer body to list one unprocessed entry, got {sent_entries!r}"
    )
    assert "Id" in sent_entries[0] and sent_entries[0]["Id"] is None, (
        f"expected the unprocessed entry to carry Id as an explicit null, got {sent_entries[0]!r}"
    )
    unprocessed = answer["UnprocessedTraceSegments"]
    assert len(unprocessed) == 1, (
        f"expected exactly one unprocessed entry for the null member, got {unprocessed!r}"
    )
    entry = unprocessed[0]
    assert entry.get("ErrorCode") == "MissingContent", (
        f"expected ErrorCode MissingContent for a null member, got {entry!r}"
    )
    assert entry.get("Message") == "Invalid segment. ErrorCode: MissingContent", (
        f"expected the MissingContent message, got {entry.get('Message')!r}"
    )

    budget = max(30.0, min(120.0, (ctx.time_left() or 900.0) - 30.0))
    segments = _segments_by_trace(xray, [first_trace, second_trace], budget_s=budget)
    for trace_id, seg_id in ((first_trace, first_id), (second_trace, second_id)):
        stored = [json.loads(s["Document"]) for s in segments[trace_id]]
        ids = sorted(doc.get("id") for doc in stored)
        assert ids == [seg_id], (
            f"trace stored segment ids {ids!r}, expected only the document sent for it"
        )
        assert stored[0].get("name") == name, (
            f"stored segment name {stored[0].get('name')!r} differs from the name sent {name!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
