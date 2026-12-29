"""custom-rule-with-an-unsupported-status-is-rejected-and-serving-is-unchanged."""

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

CHECK = "custom-rule-with-an-unsupported-status-is-rejected-and-serving-is-unchanged"
GROUP = "hosting-rules"
SERVICES = ["amplify"]

_HOME = b"<html><body>home</body></html>"
_SALE = b"<html><body>seasonal offers</body></html>"
_SITE = {"index.html": _HOME, "offers/sale.html": _SALE}
_SOURCE = "/promo.txt"
_TARGET = "/offers/sale.html"
_UNSUPPORTED = "307"
_SUPPORTED = "302"
_EXPECTED_MESSAGE = "Invalid status value in custom rules"
_APP_ID = re.compile(r"d[a-z0-9]{1,19}")
_JOB_ID = re.compile(r"[0-9]+")
_LABEL = re.compile(r"[a-z0-9-]+")
_JOB_WAIT_S = 300.0
_EDGE_WAIT_S = 240.0


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "plane:data",
      "dp:endpoint")
def run(ctx) -> None:
    """UpdateApp refuses a custom rule whose status is 307 with BadRequestException, stores no rule
    and the path still answers 404; the same rule with status 302 is stored and redirects there.

    Reference: https://docs.aws.amazon.com/amplify/hosting/userguide/redirects.html
    """
    amp = ctx.client("amplify")
    app_id = _create_app(ctx, amp)
    amp.create_branch(appId=app_id, branchName="site")

    status = _deploy(ctx, amp, app_id, "site")
    assert status == "SUCCEED", f"the manual deployment ended {status!r}"
    base = _site_url(ctx, amp, app_id, "site")
    _fetch_until(ctx, base, lambda r: r[0] == 200 and r[1] == _HOME, "the home page serves")
    rules_before = amp.get_app(appId=app_id)["app"]["customRules"]

    def rule(status_code: str) -> list:
        return [{"source": _SOURCE, "target": _TARGET, "status": status_code}]

    code, message = _refusal(lambda: amp.update_app(appId=app_id, customRules=rule(_UNSUPPORTED)))
    assert code == "BadRequestException", f"a {_UNSUPPORTED} rule was refused with {code!r}"
    assert message == _EXPECTED_MESSAGE, f"a {_UNSUPPORTED} rule was refused with {message!r}"
    rules_after = amp.get_app(appId=app_id)["app"]["customRules"]
    assert rules_after == rules_before, (
        f"the refused update changed customRules from {rules_before!r} to {rules_after!r}"
    )
    got = _fetch(ctx, base + _SOURCE.lstrip("/"))
    assert got[0] == 404, f"{_SOURCE} answered {got[0]!r} after the refused rule, expected 404"

    amp.update_app(appId=app_id, customRules=rule(_SUPPORTED))
    stored = _rules_until(ctx, amp, app_id, [(_SOURCE, _TARGET, _SUPPORTED)])
    assert stored == [(_SOURCE, _TARGET, _SUPPORTED)], (
        f"GetApp customRules after the {_SUPPORTED} rule: {stored!r}"
    )
    code, _, headers = _fetch_until(ctx, base + _SOURCE.lstrip("/"), lambda r: r[0] != 404,
                                    f"the {_SUPPORTED} rule applies")
    assert code == int(_SUPPORTED), f"{_SOURCE} answered {code!r}, expected {_SUPPORTED}"
    assert headers.get("location") == _TARGET, (
        f"the {_SUPPORTED} answer points at {headers.get('location')!r}, expected {_TARGET!r}"
    )


def _refusal(call) -> tuple:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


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


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, data in _SITE.items():
            zf.writestr(path, data)
    return buf.getvalue()


def _deploy(ctx, amp, app_id: str, branch: str) -> str:
    """Publish the site bundle with a manual deployment; return the job's terminal status."""
    created = amp.create_deployment(appId=app_id, branchName=branch)
    put = urllib.request.Request(ctx.endpoint_url(created["zipUploadUrl"]), data=_bundle(),
                                 method="PUT")
    with urllib.request.urlopen(put, timeout=60, context=_ssl_context(ctx.http_verify)) as resp:
        assert resp.status == 200, f"the bundle upload answered HTTP {resp.status!r}"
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


class _NoFollow(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


def _fetch(ctx, url: str) -> tuple:
    """One GET, redirects left unfollowed: (status, body, lower-cased headers)."""
    opener = urllib.request.build_opener(
        _NoFollow, urllib.request.HTTPSHandler(context=_ssl_context(ctx.http_verify)))
    try:
        with opener.open(urllib.request.Request(url), timeout=20) as resp:
            return resp.status, resp.read(), {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), {k.lower(): v for k, v in exc.headers.items()}


def _fetch_until(ctx, url: str, ready, what: str) -> tuple:
    """GET until ``ready`` holds: the hosting edge applies a deployment or rule change late."""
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
