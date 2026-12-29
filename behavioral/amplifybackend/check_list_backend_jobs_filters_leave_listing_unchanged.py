"""list-backend-jobs-filters-leave-listing-unchanged."""
from __future__ import annotations

import hashlib
import time
import uuid

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-backend-jobs-filters-leave-listing-unchanged"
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


def _job_ids(ab, app_id, env, **filters):
    listed = ab.list_backend_jobs(AppId=app_id, BackendEnvironmentName=env, **filters)
    return [j["JobId"] for j in listed["Jobs"]]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListBackendJobs answers the environment's whole job list under any valid Status,
    Operation or JobId value, including ones the job does not match."""
    amplify = ctx.client("amplify")
    ab = ctx.client("amplifybackend")
    app_name = ctx.unique_name("sim2real-abjobs-")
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
    assert job["Operation"] == "CreateBackend", f"the job reports operation {job['Operation']!r}"

    listings = {
        "no filter": _job_ids(ab, app_id, env),
        "Status=COMPLETED": _job_ids(ab, app_id, env, Status="COMPLETED"),
        "Status=FAILED": _job_ids(ab, app_id, env, Status="FAILED"),
        "Operation=CreateBackend": _job_ids(ab, app_id, env, Operation="CreateBackend"),
        "Operation=RemoveAllBackends": _job_ids(ab, app_id, env, Operation="RemoveAllBackends"),
        "JobId=own": _job_ids(ab, app_id, env, JobId=job_id),
        "JobId=never issued": _job_ids(ab, app_id, env, JobId=str(uuid.uuid4())),
    }
    wrong = {k: v for k, v in listings.items() if v != [job_id]}
    assert not wrong, f"listings that differ from the one job {job_id!r}: {wrong!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
