"""list-invocations-tracks-each-write-in-turn."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-invocations-tracks-each-write-in-turn"
GROUP = "pagination"
SERVICES = ["bedrock-agent-runtime"]

_WRITES = 3


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """After each CreateInvocation, ListInvocations for the session holds exactly the invocations
    written so far, each once, with a createdAt that stays fixed and never precedes an earlier write.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent-runtime_ListInvocations.html
    """
    rt = ctx.client("bedrock-agent-runtime")

    session_id = rt.create_session(tags={"sim2real": CHECK})["sessionId"]
    ctx.on_cleanup(_session_teardown(rt, session_id))

    order = []
    stamps = {}
    for step in range(_WRITES):
        made = rt.create_invocation(sessionIdentifier=session_id, description=f"{CHECK} write {step}")
        order.append(made["invocationId"])

        listed = _poll_listing(rt, session_id, set(order))
        ids = [s["invocationId"] for s in listed]
        assert sorted(ids) == sorted(order), (
            f"after write {step} the listing should hold exactly {sorted(order)!r}; got {ids!r}"
        )
        by_id = {s["invocationId"]: s for s in listed}
        for inv_id, summary in by_id.items():
            assert summary["sessionId"] == session_id, (
                f"invocation {inv_id!r} listed under sessionId {summary['sessionId']!r}, "
                f"expected {session_id!r}"
            )
            # An invocation listed earlier keeps the createdAt it was first listed with.
            if inv_id in stamps:
                assert summary["createdAt"] == stamps[inv_id], (
                    f"invocation {inv_id!r} changed createdAt from {stamps[inv_id]!r} to "
                    f"{summary['createdAt']!r} after a later write"
                )
            stamps[inv_id] = summary["createdAt"]

    # A later write is never stamped before an earlier one.
    seq = [stamps[i] for i in order]
    assert seq == sorted(seq), (
        f"createdAt should not decrease in write order; in write order it was {seq!r}"
    )


def _list_all(rt, session_id) -> list[dict]:
    """Every invocation summary of the session, two per page."""
    out = []
    token = None
    for _ in range(20):
        kwargs = {"sessionIdentifier": session_id, "maxResults": 2}
        if token:
            kwargs["nextToken"] = token
        resp = rt.list_invocations(**kwargs)
        out.extend(resp["invocationSummaries"])
        token = resp.get("nextToken")
        if not token:
            return out
    raise AssertionError("ListInvocations still returned a nextToken after 20 pages")


def _poll_listing(rt, session_id, want: set, attempts: int = 10) -> list[dict]:
    """The listing once it names every id in ``want``; raises if it never does."""
    listed = []
    for i in range(attempts):
        listed = _list_all(rt, session_id)
        if want <= {s["invocationId"] for s in listed}:
            return listed
        time.sleep(min(2.0, 0.5 * (i + 1)))
    raise AssertionError(
        f"ListInvocations never listed {sorted(want)!r}; last listing "
        f"{[s['invocationId'] for s in listed]!r}"
    )


def _session_teardown(rt, session_id):
    """End then delete the session; a session already gone is the only tolerated error."""

    def undo() -> None:
        try:
            rt.end_session(sessionIdentifier=session_id)
            rt.delete_session(sessionIdentifier=session_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
