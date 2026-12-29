"""rewrite-rule-serves-target-content-and-not-found-rule-redirects-a-missing-file-to-its-page."""

from __future__ import annotations

import http.client
import io
import re
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rewrite-rule-serves-target-content-and-not-found-rule-redirects-a-missing-file-to-its-page"
GROUP = "hosting-rules"
SERVICES = ["amplify"]

_INDEX = b"<html><body>landing page</body></html>"
_PANEL = b"<html><body>control panel shell</body></html>"
_MISSING = b"<html><body>nothing lives here</body></html>"
_SITE = {"index.html": _INDEX, "panel.html": _PANEL, "missing.html": _MISSING,
         "assets/site.css": b"main{margin:0}"}
_RULES = [
    {"source": "/console", "target": "/panel.html", "status": "200"},
    {"source": "/<*>", "target": "/missing.html", "status": "404"},
]
_APP_ID = re.compile(r"d[a-z0-9]{1,19}")
_JOB_ID = re.compile(r"[0-9]+")
_LABEL = re.compile(r"[a-z0-9-]+")
_JOB_WAIT_S = 300.0
_EDGE_WAIT_S = 240.0


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A 200 rewrite serves the target file's bytes under the source path with no Location; a 404
    catch-all answers a missing file with 302 to its page, while existing files are still served 200.

    Reference: https://docs.aws.amazon.com/amplify/hosting/userguide/redirects.html
    """
    amp = ctx.client("amplify")
    app_id = _create_app(ctx, amp)
    amp.create_branch(appId=app_id, branchName="live")

    status = _deploy(ctx, amp, app_id, "live")
    assert status == "SUCCEED", f"the manual deployment ended {status!r}"
    base = _site_url(ctx, amp, app_id, "live")
    _fetch_until(ctx, base, lambda r: r[0] == 200 and r[1] == _INDEX, "the landing page serves")
    before = _fetch(ctx, base + "console")
    assert (before[0], before[2].get("location")) == (301, "/console/"), (
        f"/console answered {before[0]!r} to {before[2].get('location')!r} before any rule,"
        " expected the trailing-slash redirect 301 to /console/")
    before_css = _fetch(ctx, base + "assets/gone.css")
    assert before_css[0] == 404, f"/assets/gone.css answered {before_css[0]!r} before any rule"

    amp.update_app(appId=app_id, customRules=_RULES)
    want = [(r["source"], r["target"], r["status"]) for r in _RULES]
    stored = _rules_until(ctx, amp, app_id, want)
    assert stored == want, f"GetApp customRules differ from the rules set: {stored!r}"

    code, body, headers = _fetch_until(
        ctx, base + "console", lambda r: r[0] == 200 and r[1] == _PANEL, "the rewrite applies")
    assert "location" not in headers, f"the rewrite sent Location {headers.get('location')!r}"
    assert (code, body) == (200, _PANEL), f"/console answered {code!r} {body[:80]!r}"

    code, _, headers = _fetch_until(ctx, base + "assets/gone.css", lambda r: r[0] != 404,
                                    "the not-found rule applies")
    assert code == 302, f"a missing file under the not-found rule answered {code!r}, expected 302"
    assert headers.get("location") == _RULES[1]["target"], (
        f"the not-found rule points at {headers.get('location')!r}"
    )
    code, body, _ = _fetch(ctx, base + _RULES[1]["target"].lstrip("/"))
    assert (code, body) == (200, _MISSING), (
        f"the not-found page itself answered {code!r} {body[:80]!r}"
    )

    code, body, _ = _fetch(ctx, base + "assets/site.css")
    assert (code, body) == (200, _SITE["assets/site.css"]), (
        f"an existing file under the catch-all answered {code!r} {body[:80]!r}"
    )


def _create_app(ctx, amp) -> str:
    """CreateApp with its delete registered at once; the account-wide creation-rate refusal
    (BadRequestException "Rate exceeded") is retried with backoff, every other refusal raises."""
    delay = 2.0
    for attempt in range(10):
        try:
            app_id = amp.create_app(name=ctx.unique_name("sim2real-behav-amp-"),
                                    tags={"sim2real": CHECK})["app"]["appId"]
        except ClientError as exc:
            err = exc.response["Error"]
            throttled = err["Code"] == "BadRequestException" and "Rate exceeded" in err.get(
                "Message", "")
            left = ctx.time_left()
            if not throttled or attempt == 9 or (left is not None and left < delay + 240.0):
                raise
            time.sleep(delay)
            delay = min(delay * 2.0, 120.0)
            continue
        ctx.on_cleanup(_teardown(lambda a=app_id: amp.delete_app(appId=a), "NotFoundException"))
        assert isinstance(app_id, str) and _APP_ID.fullmatch(app_id), (
            f"CreateApp returned appId {app_id!r}, expected one matching d[a-z0-9]+")
        return app_id
    raise AssertionError("CreateApp was not attempted")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rules_until(ctx, amp, app_id: str, want: list) -> list:
    """Read GetApp customRules as (source, target, status) until they equal ``want``."""
    deadline = time.monotonic() + _bounded(ctx, 60.0)
    while True:
        rules = amp.get_app(appId=app_id)["app"]["customRules"]
        seen = [(r["source"], r["target"], r["status"]) for r in rules]
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2.0)


def _bounded(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 30.0))


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, data in _SITE.items():
            zf.writestr(path, data)
    return buf.getvalue()


def _deploy(ctx, amp, app_id: str, branch: str) -> str:
    """Upload the site archive through a manual deployment; return the job's terminal status."""
    created = amp.create_deployment(appId=app_id, branchName=branch)
    upload = urllib.request.Request(ctx.endpoint_url(created["zipUploadUrl"]), data=_archive(),
                                    method="PUT")
    with urllib.request.urlopen(upload, timeout=60,
                                context=_ssl_context(ctx.http_verify)) as resp:
        assert resp.status == 200, f"the archive upload answered HTTP {resp.status!r}"
    job_id = created["jobId"]
    assert isinstance(job_id, str) and _JOB_ID.fullmatch(job_id), (
        f"CreateDeployment returned jobId {job_id!r}, expected a decimal string")
    amp.start_deployment(appId=app_id, branchName=branch, jobId=job_id)
    deadline = time.monotonic() + _bounded(ctx, _JOB_WAIT_S)
    while True:
        status = amp.get_job(appId=app_id, branchName=branch, jobId=job_id)["job"]["summary"][
            "status"]
        if status in ("SUCCEED", "FAILED", "CANCELLED"):
            return status
        assert time.monotonic() < deadline, f"job {job_id} still {status!r} at its deadline"
        time.sleep(2.0)


def _site_url(ctx, amp, app_id: str, branch: str) -> str:
    domain = amp.get_app(appId=app_id)["app"]["defaultDomain"]
    label = amp.get_branch(appId=app_id, branchName=branch)["branch"]["displayName"]
    assert isinstance(label, str) and _LABEL.fullmatch(label), (
        f"GetBranch returned displayName {label!r}, expected a lower-case host label")
    return ctx.endpoint_url(f"{label}.{domain}") + "/"


class _KeepRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


def _fetch(ctx, url: str) -> tuple:
    """One GET that does not follow redirects: (status, body, lower-cased headers)."""
    opener = urllib.request.build_opener(
        _KeepRedirects, urllib.request.HTTPSHandler(context=_ssl_context(ctx.http_verify)))
    try:
        with opener.open(urllib.request.Request(url), timeout=20) as resp:
            return resp.status, resp.read(), {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), {k.lower(): v for k, v in exc.headers.items()}


def _fetch_until(ctx, url: str, ready, what: str) -> tuple:
    """GET until ``ready`` holds: the hosting edge picks up a deployment or rule change late."""
    deadline = time.monotonic() + _bounded(ctx, _EDGE_WAIT_S)
    while True:
        try:
            got = _fetch(ctx, url)
        except (OSError, http.client.HTTPException) as exc:
            got = (None, repr(exc).encode(), {})
        if got[0] is not None and ready(got):
            return got
        assert time.monotonic() < deadline, (
            f"{what}: not seen at {url} by the deadline; last answer {got[0]!r} {got[1][:100]!r}"
        )
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
