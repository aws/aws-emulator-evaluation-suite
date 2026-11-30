"""stop-job-cancels-a-pending-deployment-and-list-jobs-orders-newest-first."""

from __future__ import annotations

import io
import time
import urllib.error
import urllib.request
import zipfile

from behavioral_harness import tags

CHECK = "stop-job-cancels-a-pending-deployment-and-list-jobs-orders-newest-first"
GROUP = "job-record"
SERVICES = ["amplify"]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control", "plane:data",
      "dp:endpoint")
def run(ctx) -> None:
    """StopJob on a never-started manual job moves it PENDING -> CANCELLED without reusing the
    job counter, and ListJobs then lists newest first with the cancelled job on top while
    activeJobId stays on the branch's prior successful job.
    """
    amp = ctx.client("amplify")
    app_id = _create_app(ctx)["appId"]
    amp.create_branch(appId=app_id, branchName="main")
    first_id, job = _manual_deploy(ctx, app_id, "main", {"index.html": b"<html>one</html>"})
    assert job["summary"]["status"] == "SUCCEED", f"first job ended {job['summary']['status']!r}"

    dep = amp.create_deployment(appId=app_id, branchName="main")
    assert dep["jobId"] == "2", f"the second CreateDeployment returned jobId {dep['jobId']!r}"
    pending = amp.get_job(appId=app_id, branchName="main", jobId=dep["jobId"])["job"]["summary"]["status"]
    assert pending == "PENDING", f"a never-started job is {pending!r}"
    amp.stop_job(appId=app_id, branchName="main", jobId=dep["jobId"])
    stopped = _wait_job(amp, app_id, "main", dep["jobId"])
    assert stopped["summary"]["status"] == "CANCELLED", f"StopJob left {stopped['summary']['status']!r}"

    listed = [(j["jobId"], j["status"]) for j in amp.list_jobs(appId=app_id, branchName="main")["jobSummaries"]]
    assert listed == [("2", "CANCELLED"), (first_id, "SUCCEED")], f"ListJobs returned {listed!r}"
    active = amp.get_branch(appId=app_id, branchName="main")["branch"].get("activeJobId", "")
    assert active.lstrip("0") == first_id, f"activeJobId moved to {active!r} on a cancelled job"


#: Every wait below is bounded by one of these. The CreateApp one is long on purpose: Amplify's
#: default quota is 25 app creations per hour per account (Service Quotas, "Maximum app creations
#: per hour"), so a full recording pass can exhaust it and a check must wait for the bucket to refill
#: rather than fail on our own throttling. Declaring it lifts the suite budget to 1800 s.
_JOB_DEADLINE_S = 240.0
_CREATE_APP_DEADLINE_S = 1500.0
_TERMINAL = ("SUCCEED", "FAILED", "CANCELLED")


def _create_app(ctx, **kwargs) -> dict:
    """CreateApp under a sim2real name, its delete registered the moment the id exists.

    Amplify throttles CreateApp account-wide with BadRequestException "Rate exceeded"; that refusal
    is retried with a bounded backoff, and every other refusal is raised as the finding it is.
    """
    from botocore.exceptions import ClientError

    amp = ctx.client("amplify")
    kwargs.setdefault("name", ctx.unique_name("sim2real-amp-"))
    kwargs.setdefault("tags", {"sim2real": CHECK})
    deadline = time.monotonic() + _CREATE_APP_DEADLINE_S
    delay = 10.0
    while True:
        try:
            app = amp.create_app(**kwargs)["app"]
        except ClientError as exc:
            throttled = (
                exc.response["Error"]["Code"] == "BadRequestException"
                and "Rate exceeded" in str(exc)
            )
            if not throttled or time.monotonic() > deadline:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 60.0)
            continue
        app_id = app["appId"]
        ctx.on_cleanup(lambda: _delete_app_quietly(amp, app_id))
        return app


def _delete_app_quietly(amp, app_id: str) -> None:
    """The on_cleanup slot for an app: NotFound means already gone; anything else raises."""
    from botocore.exceptions import ClientError

    try:
        amp.delete_app(appId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _wait_job(amp, app_id: str, branch: str, job_id: str) -> dict:
    """Poll GetJob to a terminal status; return the whole job record."""
    deadline = time.monotonic() + _JOB_DEADLINE_S
    while True:
        job = amp.get_job(appId=app_id, branchName=branch, jobId=job_id)["job"]
        status = job["summary"]["status"]
        if status in _TERMINAL:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(
                f"job {job_id} on {branch} still {status!r} after {_JOB_DEADLINE_S}s"
            )
        time.sleep(3.0)


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, body in files.items():
            zf.writestr(name, body)
    return buf.getvalue()


def _upload(ctx, url: str, data: bytes) -> int:
    """PUT a deployment artifact to the pre-signed URL CreateDeployment handed out."""
    target_url, route_headers = ctx.endpoint_route(url)
    req = urllib.request.Request(target_url, data=data, method="PUT", headers=route_headers)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.status


def _manual_deploy(ctx, app_id: str, branch: str, files: dict) -> tuple:
    """CreateDeployment -> PUT the zip -> StartDeployment -> poll. Returns (job_id, job)."""
    amp = ctx.client("amplify")
    dep = amp.create_deployment(appId=app_id, branchName=branch)
    status = _upload(ctx, dep["zipUploadUrl"], _zip(files))
    assert status == 200, f"the zip PUT to the upload URL returned HTTP {status}"
    amp.start_deployment(appId=app_id, branchName=branch, jobId=dep["jobId"])
    return dep["jobId"], _wait_job(amp, app_id, branch, dep["jobId"])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
