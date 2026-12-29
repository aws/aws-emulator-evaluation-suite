"""update-branch-rejects-a-multi-line-display-name-and-keeps-serving-the-old-prefix."""
from __future__ import annotations

import io
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-branch-rejects-a-multi-line-display-name-and-keeps-serving-the-old-prefix"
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


def _error(fn):
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _poll_page(ctx, url: str, marker: str):
    """The first answer serving ``marker`` within the bounded wait, else the last answer seen."""
    deadline = time.monotonic() + _cap(ctx, 180.0)
    answer = (None, "")
    while time.monotonic() < deadline:
        answer = _get(ctx, url)
        if answer[0] == 200 and marker in answer[1]:
            break
        time.sleep(2)
    return answer


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """UpdateBranch refuses a display name holding a line break and the site stays on its old prefix;
    a hyphenated display name is accepted and the deployed site is then served on that new prefix.
    """
    amplify = ctx.client("amplify")
    app_name = ctx.unique_name("sim2real-behav-amplify-")
    branch_name = ctx.unique_name("sim2real-behav-br-").lower()
    first_name = ctx.unique_name("sim2real-first-").lower()
    second_name = ctx.unique_name("sim2real-second-").lower()
    marker = ctx.unique_name("served-page-")

    app = amplify.create_app(
        name=app_name, description="sim2real-behav", tags={"sim2real": CHECK}
    )["app"]
    app_id = app["appId"]
    ctx.on_cleanup(_teardown(lambda: amplify.delete_app(appId=app_id), "NotFoundException"))
    amplify.create_branch(
        appId=app_id, branchName=branch_name, displayName=first_name, enableAutoBuild=False
    )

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
    first_url = ctx.endpoint_url(f"https://{first_name}.{domain}/")
    second_url = ctx.endpoint_url(f"https://{second_name}.{domain}/")
    served = _poll_page(ctx, first_url, marker)
    assert served[0] == 200 and marker in served[1], (
        f"the first prefix answered {served[0]!r} with {served[1][:200]!r}, not the deployed page"
    )

    bad_name = f"{first_name}\nsecond line"
    refused = _error(
        lambda: amplify.update_branch(appId=app_id, branchName=branch_name, displayName=bad_name)
    )
    # AWS words this refusal as a create failure on UpdateBranch too.
    assert refused == (
        "BadRequestException",
        f"Failed to create branch. The display name {bad_name} is invalid.",
    ), f"a multi-line display name was refused with {refused!r}"
    kept = amplify.get_branch(appId=app_id, branchName=branch_name)["branch"]["displayName"]
    assert kept == first_name, f"after the refused update the display name reads {kept!r}"
    still = _get(ctx, first_url)
    assert still[0] == 200 and marker in still[1], (
        f"after the refused update the first prefix answered {still[0]!r} with {still[1][:200]!r}"
    )

    updated = amplify.update_branch(
        appId=app_id, branchName=branch_name, displayName=second_name
    )["branch"]
    assert updated["displayName"] == second_name, f"update stored {updated['displayName']!r}"
    deadline = time.monotonic() + _cap(ctx, 30.0)
    stored = None
    while time.monotonic() < deadline:
        stored = amplify.get_branch(appId=app_id, branchName=branch_name)["branch"]["displayName"]
        if stored == second_name:
            break
        time.sleep(2)
    assert stored == second_name, f"after the accepted update the display name reads {stored!r}"
    moved = _poll_page(ctx, second_url, marker)
    assert moved[0] == 200 and marker in moved[1], (
        f"the new prefix answered {moved[0]!r} with {moved[1][:200]!r}, not the deployed page"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
