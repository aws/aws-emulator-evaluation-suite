"""basic-auth-branch-rejects-anonymous-and-wrong-credentials-with-401."""

from __future__ import annotations

import base64
import io
import time
import urllib.error
import urllib.request
import zipfile

from behavioral_harness import tags

CHECK = "basic-auth-branch-rejects-anonymous-and-wrong-credentials-with-401"
GROUP = "access-control"
SERVICES = ["amplify"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane", "plane:data",
      "dp:endpoint")
def run(ctx) -> None:
    """Branch basic auth is enforced AT THE EDGE: anonymous and wrong-password GETs answer 401 with a
    Basic challenge, the right credentials get the page, and GetBranch never echoes the secret.
    Disabling auth again must re-open the page.
    """
    amp = ctx.client("amplify")
    app_id = _create_app(ctx)["appId"]
    amp.create_branch(appId=app_id, branchName="main")
    page = b"<html><body>behind basic auth</body></html>"
    _, job = _manual_deploy(ctx, app_id, "main", {"index.html": page})
    assert job["summary"]["status"] == "SUCCEED", f"deployment ended {job['summary']['status']!r}"
    url = _branch_url(ctx, app_id, "main")
    _http_until(ctx, url, lambda g: g[0] == 200, "the open branch serves")

    user, secret = "probe", "sim2real-" + ctx.unique_name("pw-")[-12:]
    submitted = base64.b64encode(f"{user}:{secret}".encode()).decode()
    amp.update_branch(appId=app_id, branchName="main", enableBasicAuth=True,
                      basicAuthCredentials=submitted)
    status, _, headers = _http_until(ctx, url, lambda g: g[0] == 401, "basic auth takes effect")
    assert headers.get("www-authenticate", "").startswith("Basic"), (
        f"the 401 carries challenge {headers.get('www-authenticate')!r}"
    )
    status, body, _ = _http(ctx, url, auth=f"{user}:{secret}")
    assert status == 200 and body == page, f"the right credentials got {status} {body[:60]!r}"
    status, _, _ = _http(ctx, url, auth=f"{user}:wrong-{secret}")
    assert status == 401, f"a wrong password got {status}, expected 401"

    stored = amp.get_branch(appId=app_id, branchName="main")["branch"]
    assert stored["enableBasicAuth"] is True, f"enableBasicAuth {stored['enableBasicAuth']!r}"
    assert stored.get("basicAuthCredentials") not in (None, "", submitted), (
        "GetBranch must report credentials, and not the submitted value verbatim"
    )
    assert secret not in base64.b64decode(stored["basicAuthCredentials"]).decode("latin-1"), (
        "GetBranch's credentials decode to the plaintext password"
    )

    amp.update_branch(appId=app_id, branchName="main", enableBasicAuth=False)
    _http_until(ctx, url, lambda g: g[0] == 200 and g[1] == page,
                "disabling basic auth re-opens the page")


#: Every wait below is bounded by one of these. The CreateApp one is long on purpose: Amplify's
#: default quota is 25 app creations per hour per account (Service Quotas, "Maximum app creations
#: per hour"), so a full recording pass can exhaust it and a check must wait for the bucket to refill
#: rather than fail on our own throttling. Declaring it lifts the suite budget to 1800 s.
_JOB_DEADLINE_S = 240.0
_HTTP_DEADLINE_S = 180.0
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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


def _http(ctx, url: str, auth: str | None = None) -> tuple:
    """One raw GET, redirects NOT followed. Returns (status, body bytes, lower-cased headers)."""
    target_url, route_headers = ctx.endpoint_route(url)
    req = urllib.request.Request(target_url, headers=route_headers)
    if auth is not None:
        req.add_header("Authorization", "Basic " + base64.b64encode(auth.encode()).decode())
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=15) as resp:
            return resp.status, resp.read(), {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), {k.lower(): v for k, v in exc.headers.items()}


def _http_until(ctx, url: str, predicate, what: str, auth: str | None = None) -> tuple:
    """Poll a raw GET until predicate((status, body, headers)) holds; the hosting edge converges
    in seconds after a job or config change, and is not promptly consistent."""
    deadline = time.monotonic() + _HTTP_DEADLINE_S
    while True:
        try:
            got = _http(ctx, url, auth)
        except (urllib.error.URLError, OSError) as exc:
            got = (None, str(exc).encode(), {})
        if got[0] is not None and predicate(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{what}: not met within {_HTTP_DEADLINE_S}s; last GET {url} gave "
                f"{got[0]!r} {got[1][:120]!r}"
            )
        time.sleep(3.0)


def _branch_url(ctx, app_id: str, branch: str) -> str:
    """The branch's hosting URL, built from what the API reports (displayName + defaultDomain)."""
    amp = ctx.client("amplify")
    domain = amp.get_app(appId=app_id)["app"]["defaultDomain"]
    display = amp.get_branch(appId=app_id, branchName=branch)["branch"]["displayName"]
    return f"https://{display}.{domain}/"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
