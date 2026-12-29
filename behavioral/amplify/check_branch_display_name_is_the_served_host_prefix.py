"""branch-display-name-is-the-served-host-prefix."""
from __future__ import annotations

import io
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "branch-display-name-is-the-served-host-prefix"
GROUP = "hosting"
SERVICES = ["amplify"]


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _site_zip(marker: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.html", f"<html><body>{marker}</body></html>")
    return buf.getvalue()


def _get(ctx, url: str):
    """(status, body text) of one GET; an HTTP error answer is a result, not an exception."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError:
        return None, ""


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A branch's display name, not its branch name, is the host prefix its deployed site is served on.

    Reference: https://docs.aws.amazon.com/amplify/hosting/APIReference/API_CreateBranch.html
    """
    amplify = ctx.client("amplify")
    app_name = ctx.unique_name("sim2real-behav-amplify-")
    branch_name = ctx.unique_name("sim2real-behav-br-").lower()
    display_name = ctx.unique_name("sim2real-site-").lower()
    marker = ctx.unique_name("served-page-")

    app = amplify.create_app(
        name=app_name, description="sim2real-behav", tags={"sim2real": CHECK}
    )["app"]
    app_id = app["appId"]
    ctx.on_cleanup(_teardown(lambda: amplify.delete_app(appId=app_id), "NotFoundException"))

    branch = amplify.create_branch(
        appId=app_id, branchName=branch_name, displayName=display_name, enableAutoBuild=False
    )["branch"]
    assert branch["displayName"] == display_name, f"display name stored as {branch['displayName']!r}"

    deployment = amplify.create_deployment(appId=app_id, branchName=branch_name)
    upload = urllib.request.Request(
        ctx.endpoint_url(deployment["zipUploadUrl"]), data=_site_zip(marker), method="PUT"
    )
    with urllib.request.urlopen(upload, timeout=60, context=_ssl_context(ctx.http_verify)) as resp:
        assert resp.status == 200, f"zip upload answered {resp.status!r}"
    job_id = deployment["jobId"]
    amplify.start_deployment(appId=app_id, branchName=branch_name, jobId=job_id)

    deadline = time.monotonic() + _cap(ctx, 300.0)
    status = None
    while time.monotonic() < deadline:
        status = amplify.get_job(appId=app_id, branchName=branch_name, jobId=job_id)["job"][
            "summary"
        ]["status"]
        if status in ("SUCCEED", "FAILED", "CANCELLED"):
            break
        time.sleep(2)
    assert status == "SUCCEED", f"deployment job ended in {status!r}"

    domain = amplify.get_app(appId=app_id)["app"]["defaultDomain"]
    display_url = ctx.endpoint_url(f"https://{display_name}.{domain}/")
    branch_url = ctx.endpoint_url(f"https://{branch_name}.{domain}/")

    deadline = time.monotonic() + _cap(ctx, 180.0)
    served = (None, "")
    while time.monotonic() < deadline:
        served = _get(ctx, display_url)
        if served[0] == 200 and marker in served[1]:
            break
        time.sleep(2)
    assert served[0] == 200 and marker in served[1], (
        f"the display-name host answered {served[0]!r} with {served[1][:200]!r}, not the deployed page"
    )

    # The branch-name host was never configured, so it stays unserved on every read.
    others = [_get(ctx, branch_url)[0] for _ in range(3)]
    assert others == [404, 404, 404], f"the branch-name host answered {others!r}, expected 404 each time"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
