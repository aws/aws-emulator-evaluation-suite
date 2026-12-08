"""terminate-target-instances-unowned-servers-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "terminate-target-instances-unowned-servers-rejected"
GROUP = "launch-jobs"
SERVICES = ["mgn"]


def _caught(ctx, mgn, fn) -> ClientError:
    """Run ``fn`` expecting a ClientError; a returned job is deleted and fails the check."""
    try:
        job = fn()
    except ClientError as exc:
        return exc
    started = (job.get("job") or {}).get("jobID")
    if started:
        ctx.on_cleanup(lambda: mgn.delete_job(jobID=started))
    raise AssertionError(f"TerminateTargetInstances started a job instead of refusing: {job!r}")


def _job_ids(mgn) -> set:
    """Job ids across every DescribeJobs page, unfiltered, so no job field decides membership."""
    out = set()
    for page in mgn.get_paginator("describe_jobs").paginate():
        out |= {j.get("jobID") for j in page.get("items", [])}
    return out


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "requires:mgn-initialized",
)
def run(ctx) -> None:
    """Terminating launched instances of source server ids the account does not hold is refused
    with one not-found entry per id, and the unfiltered job listing gains no job.
    """
    mgn = ctx.client("mgn")
    req_tag = ctx.unique_name("sim2real-tti-")
    targets = ["s-" + hashlib.sha256(f"{req_tag}:{k}".encode()).hexdigest()[:17] for k in "abc"]
    listed_before = _job_ids(mgn)

    exc = _caught(
        ctx,
        mgn,
        lambda: mgn.terminate_target_instances(
            sourceServerIDs=targets, tags={"sim2real": req_tag}
        ),
    )
    head = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    assert head == (
        "ConflictException",
        "Could not terminate any launched instance - some or all of the specified source servers "
        "do not exist, or have the wrong lifecycle state, or other issue encountered.",
    ), f"TerminateTargetInstances answered {head!r}"
    http = exc.response["ResponseMetadata"]["HTTPStatusCode"]
    assert http == 409, f"the refusal carried HTTP {http!r}, expected 409"

    per_id = {
        e.get("resourceId"): (e.get("code"), e.get("message"))
        for e in exc.response.get("errors") or []
    }
    want = {
        sid: ("ResourceNotFoundException", f"Source server with Id: '{sid}' was not found")
        for sid in targets
    }
    assert per_id == want, f"per-id errors were {per_id!r}, expected {want!r}"

    new_jobs = _job_ids(mgn) - listed_before
    assert new_jobs == set(), f"the refused request added {len(new_jobs)} job(s) to the listing"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
