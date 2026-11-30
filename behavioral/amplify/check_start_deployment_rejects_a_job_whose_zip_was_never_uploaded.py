"""start-deployment-rejects-a-job-whose-zip-was-never-uploaded."""

from __future__ import annotations

import io
import time
import urllib.error
import urllib.request
import zipfile

from behavioral_harness import tags

CHECK = "start-deployment-rejects-a-job-whose-zip-was-never-uploaded"
GROUP = "job-validation"
SERVICES = ["amplify"]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control", "plane:data",
      "dp:endpoint")
def run(ctx) -> None:
    """StartDeployment before the zip is PUT to its pre-signed URL is refused BadRequestException
    and the job stays PENDING; uploading to that same URL and retrying the identical call then
    succeeds.
    """
    amp = ctx.client("amplify")
    app_id = _create_app(ctx)["appId"]
    amp.create_branch(appId=app_id, branchName="main")
    dep = amp.create_deployment(appId=app_id, branchName="main")

    err = _client_error(lambda: amp.start_deployment(appId=app_id, branchName="main",
                                                      jobId=dep["jobId"]))
    assert err == (
        "BadRequestException",
        "Deployment file has not been uploaded, please make sure you uploaded the deployment "
        "file prior to invoke this api.",
    ), err
    status = amp.get_job(appId=app_id, branchName="main", jobId=dep["jobId"])["job"]["summary"]["status"]
    assert status == "PENDING", f"the refused job is {status!r}, expected it left PENDING"

    put = _upload(ctx, dep["zipUploadUrl"], _zip({"index.html": b"<html>uploaded</html>"}))
    assert put == 200, f"upload PUT returned {put}"
    amp.start_deployment(appId=app_id, branchName="main", jobId=dep["jobId"])
    job = _wait_job(amp, app_id, "main", dep["jobId"])
    assert job["summary"]["status"] == "SUCCEED", f"after upload the job ended {job['summary']['status']!r}"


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
    """The on_cleanup slot for an app: NotFound means already gone; anything else is raised."""
    from botocore.exceptions import ClientError

    try:
        amp.delete_app(appId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _client_error(fn) -> tuple[str, str]:
    """Call fn() and return its (code, message); an unexpected success raises, so an emulator
    accepting a call real AWS refuses never reads as a mere code mismatch."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a ClientError, call succeeded: {result!r}")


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
