"""jobs-query-filter-on-deleted-queue-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jobs-query-filter-on-deleted-queue-rejected"
GROUP = "jobs-query"
SERVICES = ["mediaconvert"]


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused, it succeeded with {got!r}")


def _final_status(mc, query_id: str) -> str:
    """Poll GetJobsQueryResults until the query leaves SUBMITTED and PROGRESSING."""
    deadline = time.monotonic() + 60.0
    status = None
    while time.monotonic() < deadline:
        status = mc.get_jobs_query_results(Id=query_id).get("Status")
        if status in ("COMPLETE", "ERROR"):
            return status
        time.sleep(2.0)
    raise AssertionError(f"jobs query never reached a terminal status, last {status!r}")


def _drop_queue(mc, name: str):
    def undo() -> None:
        try:
            mc.delete_queue(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A jobs query filtered on a queue is accepted while the queue exists and refused with
    NotFoundException naming the queue filter, by name and by ARN, once the queue is deleted.
    """
    mc = ctx.client("mediaconvert")
    name = ctx.unique_name("sim2real-mcjq-gone-")
    queue = mc.create_queue(Name=name, Status="PAUSED", Tags={"sim2real": CHECK})["Queue"]
    ctx.on_cleanup(_drop_queue(mc, name))
    arn = queue["Arn"]
    assert arn.endswith(f":queues/{name}"), f"queue ARN {arn!r} does not end with its name"

    for value in (name, arn):
        started = mc.start_jobs_query(FilterList=[{"Key": "queue", "Values": [value]}], MaxResults=5)
        status = _final_status(mc, started["Id"])
        assert status == "COMPLETE", f"query on the live queue ({value!r}) ended {status!r}"

    mc.delete_queue(Name=name)
    gone = _refusal(lambda: mc.get_queue(Name=name))
    assert gone == ("NotFoundException", "The resource you specified in name was not found."), (
        f"GetQueue on the deleted queue answered {gone!r}"
    )

    expected = ("NotFoundException", "The resource you specified in queue was not found.")
    for value in (name, arn):
        got = _refusal(
            lambda v=value: mc.start_jobs_query(FilterList=[{"Key": "queue", "Values": [v]}])
        )
        assert got == expected, f"query on the deleted queue ({value!r}) answered {got!r}"

    # The same request with no queue filter is still served.
    unfiltered = mc.start_jobs_query(MaxResults=1)
    status = _final_status(mc, unfiltered["Id"])
    assert status == "COMPLETE", f"unfiltered query after the refusal ended {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
