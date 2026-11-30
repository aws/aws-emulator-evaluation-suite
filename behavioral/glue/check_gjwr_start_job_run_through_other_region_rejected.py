"""gjwr-start-job-run-through-other-region-rejected."""

from __future__ import annotations

import sys

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gjwr-start-job-run-through-other-region-rejected"
GROUP = "region-scoping"
SERVICES = ["glue"]


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """From another region, StartJobRun and GetJobRuns on this region's job raise
    EntityNotFoundException with their exact messages, and in the job's own region GetJob returns
    it with no JobRuns.
    """
    other = _other_region(ctx)
    name = ctx.unique_name("sim2real-gjwr-run-")
    glue, g_other = ctx.client("glue"), ctx.client("glue", region=other)
    _make_job(ctx, glue, name)

    want = ("EntityNotFoundException", "Failed to start job run due to missing metadata.")
    got = _error(lambda: g_other.start_job_run(JobName=name))
    assert got == want, (
        f"{other}: StartJobRun for a {ctx.region} job raised {got!r}, expected {want!r}"
    )
    want_history = ("EntityNotFoundException", "Job not found.")
    history = _error(lambda: g_other.get_job_runs(JobName=name))
    assert history == want_history, (
        f"{other}: GetJobRuns for a {ctx.region} job raised {history!r}, expected {want_history!r}"
    )
    assert glue.get_job(JobName=name)["Job"]["Name"] == name, f"{ctx.region} no longer serves {name!r}"
    runs = glue.get_job_runs(JobName=name).get("JobRuns")
    assert runs == [], f"{ctx.region}: the refused foreign StartJobRun left runs {runs!r}"


def _other_region(ctx) -> str:
    """A commercial region distinct from ctx.region."""
    # Region literals are deliberate: any two distinct commercial regions test the same claim.
    return "us-east-1" if ctx.region != "us-east-1" else "us-west-2"


def _error(fn) -> tuple[str, str]:
    """The botocore (Error.Code, Error.Message) fn() raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError("the call under test SUCCEEDED where real AWS refuses it")


def _role_arn(ctx, name: str) -> str:
    """A role ARN in the caller's account. CreateJob accepts a role that does not exist, so no IAM
    resource is needed."""
    return f"arn:aws:iam::{ctx.account}:role/{name}"


def _make_job(ctx, glue, name: str, **kw) -> str:
    """CreateJob with its delete registered immediately after; DeleteJob is idempotent."""
    spec = {"Name": name, "Role": _role_arn(ctx, name + "-role"),
            "Command": {"Name": "glueetl", "PythonVersion": "3",
                        "ScriptLocation": f"s3://{name}-assets/scripts/job.py"},
            "GlueVersion": "4.0"}
    spec.update(kw)
    glue.create_job(**spec)

    def _net() -> None:
        try:
            glue.delete_job(JobName=name)
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(f"glue job {name}: {type(exc).__name__}: {exc}") from exc

    ctx.on_cleanup(_net)
    return name


def _job_names(glue, **kw) -> list[str]:
    """Every job name ListJobs returns, paginated: the account may hold other jobs."""
    names: list[str] = []
    token = None
    while True:
        resp = glue.list_jobs(**({**kw, "NextToken": token} if token else kw))
        names.extend(resp.get("JobNames") or [])
        token = resp.get("NextToken")
        if not token:
            return names


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
