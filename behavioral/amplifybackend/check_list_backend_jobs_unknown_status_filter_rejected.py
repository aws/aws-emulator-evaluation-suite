"""list-backend-jobs-unknown-status-filter-rejected."""
from __future__ import annotations

import hashlib
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-backend-jobs-unknown-status-filter-rejected"
GROUP = "query"
SERVICES = ["amplifybackend"]


def _env_name(ctx) -> str:
    """A backend environment name: lowercase letters only, as the service requires."""
    digest = hashlib.sha256(ctx.unique_name("sim2real-abenv-").encode()).digest()
    return "".join(chr(ord("a") + b % 26) for b in digest[:9])


def _wait_job(ab, app_id, env, job_id, budget_s):
    """Read the job until it reports COMPLETED or an error; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        job = ab.get_backend_job(AppId=app_id, BackendEnvironmentName=env, JobId=job_id)
        if job["Status"] == "COMPLETED" or job.get("Error"):
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"job did not settle within {budget_s}s: {job!r}")
        time.sleep(2)


def _remove_env(ab, app_id, env):
    """Delete the environment and wait for its delete job, so the app outlives the teardown."""
    try:
        gone = ab.delete_backend(AppId=app_id, BackendEnvironmentName=env)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("NotFoundException", "ResourceNotFoundException"):
            return
        raise
    job = _wait_job(ab, app_id, env, gone["JobId"], 600)
    if job["Status"] != "COMPLETED":
        raise AssertionError(f"environment delete did not complete: {job!r}")


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got {result!r}")


def _job_ids(ab, app_id, env, **filters):
    listed = ab.list_backend_jobs(AppId=app_id, BackendEnvironmentName=env, **filters)
    return [j["JobId"] for j in listed["Jobs"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListBackendJobs on a live environment refuses a Status filter outside FAILED, COMPLETED,
    RUNNING and PENDING with a ValidationException, while a listed status answers the job."""
    amplify = ctx.client("amplify")
    ab = ctx.client("amplifybackend")
    app_name = ctx.unique_name("sim2real-abstat-")
    app_id = amplify.create_app(name=app_name, tags={"sim2real": CHECK})["app"]["appId"]
    ctx.on_cleanup(lambda: amplify.delete_app(appId=app_id))

    env = _env_name(ctx)
    created = ab.create_backend(AppId=app_id, AppName=app_name, BackendEnvironmentName=env)
    ctx.on_cleanup(lambda: _remove_env(ab, app_id, env))
    job_id = created["JobId"]

    left = ctx.time_left()
    left = 900.0 if left is None else left
    job = _wait_job(ab, app_id, env, job_id, max(30.0, min(600.0, left - 60.0)))
    assert job["Status"] == "COMPLETED" and not job.get("Error"), (
        f"the environment's create job did not complete: {job!r}"
    )

    control = _job_ids(ab, app_id, env, Status="COMPLETED")
    assert control == [job_id], f"Status=COMPLETED listed {control!r}, expected [{job_id!r}]"

    refused = (
        "ValidationException",
        "An error occurred while processing your request: "
        "status must be one of FAILED, COMPLETED, RUNNING, PENDING",
    )
    # A value that is no status at all, and the lowercase spelling of a listed one: both are
    # outside the case-sensitive set.
    for status in ("NOT_A_STATUS", "completed"):
        got = _refusal(
            lambda s=status: ab.list_backend_jobs(
                AppId=app_id, BackendEnvironmentName=env, Status=s
            )
        )
        assert got == refused, f"Status={status!r} was answered with {got!r}"

    after = _job_ids(ab, app_id, env)
    assert after == [job_id], f"after the refusal the environment lists {after!r}, not [{job_id!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
