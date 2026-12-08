"""consolidated-report-page-size-above-limit-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'consolidated-report-page-size-above-limit-rejected'
GROUP = 'reports'
SERVICES = ['wellarchitected']

_LIMIT = 15


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _listed(wa, workload_id, page_size):
    """Whether ``workload_id`` appears in the JSON report paged at ``page_size``."""
    token = None
    while True:
        kw = {"Format": "JSON", "MaxResults": page_size}
        if token:
            kw["NextToken"] = token
        page = wa.get_consolidated_report(**kw)
        assert len(page.get("Metrics", [])) <= page_size, (
            f"a page of MaxResults={page_size} held {len(page['Metrics'])} metrics"
        )
        if any(m.get("WorkloadId") == workload_id for m in page.get("Metrics", [])):
            return True
        token = page.get("NextToken")
        if not token:
            return False


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetConsolidatedReport pages at most 15 metrics: MaxResults 15 lists the account's own
    workload, and MaxResults 16 is refused with a validation error naming the bound.
    """
    wa = ctx.client("wellarchitected")
    created = wa.create_workload(
        WorkloadName=ctx.unique_name("sim2real-behav-wa-page-"),
        Description="Workload listed by a bounded consolidated report page",
        Environment="PREPRODUCTION",
        Lenses=["wellarchitected"],
        AwsRegions=[ctx.region],
        ReviewOwner="owner@example.com",
        ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )
    wid = created["WorkloadId"]
    ctx.on_cleanup(_teardown(
        lambda w=wid: wa.delete_workload(WorkloadId=w, ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))
    assert len(wid) == 32 and all(c in "0123456789abcdef" for c in wid), (
        f"CreateWorkload returned WorkloadId {wid!r}, not 32 lowercase hex characters"
    )

    deadline = time.monotonic() + max(30.0, min(240.0, ctx.time_left() - 60.0))
    while not _listed(wa, wid, _LIMIT):
        assert time.monotonic() < deadline, "the new workload never appeared in the report"
        time.sleep(2.0)

    got = _refusal(lambda: wa.get_consolidated_report(Format="JSON", MaxResults=_LIMIT + 1))
    assert got == (
        "ValidationException", f"[Validation] MaxResults must be between 1 and {_LIMIT}."
    ), f"MaxResults={_LIMIT + 1} gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
