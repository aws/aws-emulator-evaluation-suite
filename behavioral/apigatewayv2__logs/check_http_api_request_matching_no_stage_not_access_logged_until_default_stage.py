"""http-api-request-matching-no-stage-not-access-logged-until-default-stage."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-request-matching-no-stage-not-access-logged-until-default-stage"
GROUP = "access-logging"
SERVICES = ["apigatewayv2", "logs"]

_STAMP = {"sim2real": "http-api-no-stage-match"}
_FORMAT = json.dumps(
    {"rid": "$context.requestId", "stage": "$context.stage", "path": "$context.path",
     "status": "$context.status"}
)
_NOT_FOUND = {"message": "Not Found"}
_DELIVERY_WAIT_S = 600.0


def _drop(undo, *gone_codes):
    """A teardown that treats only ``gone_codes`` as already deleted; anything else raises."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return go


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _get(ctx, url):
    """(status, parsed JSON body) of one unsigned GET; (None, the error) when the connection
    fails, so a caller polling a stage that is still coming up can send again."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=15, context=_tls(ctx.http_verify)) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read()
    except OSError as exc:
        return None, repr(exc)
    try:
        return status, json.loads(raw.decode() or "null")
    except ValueError:
        return status, raw.decode(errors="replace")


def _records(logs, group, token):
    """Every access-log record in ``group`` whose path contains ``token``."""
    found = []
    pages = logs.get_paginator("filter_log_events").paginate(
        logGroupName=group, filterPattern=f'"{token}"'
    )
    for page in pages:
        for event in page.get("events", []):
            try:
                record = json.loads(event["message"])
            except ValueError:
                continue
            if token in record.get("path", ""):
                found.append(record)
    return found


def _wait_record(ctx, logs, group, token):
    """(seconds, records) until a record for ``token`` lands; raises when none does."""
    start = time.monotonic()
    deadline = start + min(_DELIVERY_WAIT_S, max(20.0, ctx.time_left() - 90.0))
    while True:
        found = _records(logs, group, token)
        if found:
            return time.monotonic() - start, found
        if time.monotonic() > deadline:
            raise AssertionError(f"no access-log record for path token {token!r} arrived")
        time.sleep(2)


def _hold_absent(logs, group, tokens, window_s):
    """Records for any of ``tokens`` seen over ``window_s`` seconds of reads."""
    deadline = time.monotonic() + window_s
    seen = []
    while True:
        for token in tokens:
            seen.extend(_records(logs, group, token))
        if seen or time.monotonic() >= deadline:
            return seen
        time.sleep(2)


def _logged_under(logs, group, prefix):
    """True when any access-log record in ``group`` has a path containing ``prefix``."""
    for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group):
        for event in page.get("events", []):
            try:
                record = json.loads(event["message"])
            except ValueError:
                continue
            if prefix in record.get("path", ""):
                return True
    return False


def _warm(ctx, logs, group, base, label):
    """GET a fresh ``base``/ping/<token> each interval until one is access-logged, so the
    stage is known to serve and log before anything is graded against it."""
    prefix = f"{label}-w"
    deadline = time.monotonic() + min(_DELIVERY_WAIT_S, max(20.0, ctx.time_left() - 90.0))
    sent, next_send = 0, 0.0
    while True:
        if time.monotonic() >= next_send:  # a fresh request every 10 s while the stage propagates
            _get(ctx, f"{base}/ping/{prefix}{sent}")
            sent, next_send = sent + 1, time.monotonic() + 10.0
        if _logged_under(logs, group, prefix):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"no request under {base!r} was access-logged by the deadline")
        time.sleep(2)


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With no $default stage, a request whose first path segment names no stage gets the
    Not Found envelope and writes no access log; once a logged $default stage exists, the
    same request is served by it and logged with stage $default.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-stages.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-logging.html
    """
    logs = ctx.client("logs")
    agw = ctx.client("apigatewayv2")

    group = f"/sim2real/xsvc/{ctx.unique_name('nostage-')}"
    logs.create_log_group(logGroupName=group, tags=_STAMP)
    ctx.on_cleanup(_drop(lambda: logs.delete_log_group(logGroupName=group),
                         "ResourceNotFoundException"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    settings = {"DestinationArn": group_arn, "Format": _FORMAT}

    api = agw.create_api(Name=ctx.unique_name("sim2real-xsvc-nostage-"), ProtocolType="HTTP",
                         Tags=_STAMP)
    api_id, endpoint = api["ApiId"], api["ApiEndpoint"]
    ctx.on_cleanup(_drop(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    live = ctx.stage_url(endpoint, "live")
    root = ctx.stage_url(endpoint, "$default")
    # The route's integration is the API's own live stage at a path no route matches, so a
    # matched request ends inside the API, never leaves it, and is answered with the live
    # stage's 404 Not Found envelope.
    integration_id = agw.create_integration(
        ApiId=api_id, IntegrationType="HTTP_PROXY", IntegrationMethod="GET",
        IntegrationUri=f"{live}/halt", PayloadFormatVersion="1.0",
    )["IntegrationId"]
    agw.create_route(ApiId=api_id, RouteKey="GET /ping/{token}",
                     Target=f"integrations/{integration_id}")

    agw.create_stage(ApiId=api_id, StageName="live", AutoDeploy=True, AccessLogSettings=settings,
                     Tags=_STAMP)
    ctx.on_cleanup(_drop(lambda: agw.delete_stage(ApiId=api_id, StageName="live"),
                         "NotFoundException"))
    marker = ctx.unique_name("m")
    _warm(ctx, logs, group, live, marker)

    # Neither "ping" nor "livex" is a stage, and there is no $default stage to fall back to.
    stray = [f"{marker}-sa", f"{marker}-sb"]
    for url in (f"{root}/ping/{stray[0]}", f"{root}/livex/ping/{stray[1]}"):
        status, body = _get(ctx, url)
        assert (status, body) == (404, _NOT_FOUND), (
            f"GET {url} with no matching stage answered {status!r} {body!r}, "
            f"expected 404 {_NOT_FOUND!r}"
        )

    # Control after the stray requests: the same route under the live stage is logged.
    control = f"{marker}-c"
    status, body = _get(ctx, f"{live}/ping/{control}")
    assert (status, body) == (404, _NOT_FOUND), (
        f"the matched control request answered {status!r} {body!r}, expected the integration's "
        f"404 {_NOT_FOUND!r}"
    )
    latency, records = _wait_record(ctx, logs, group, control)
    assert [(r["stage"], r["status"], r["path"]) for r in records] == [
        ("live", "404", f"/live/ping/{control}")
    ], f"the control request was logged as {records!r}"
    seen = _hold_absent(logs, group, stray, max(10.0, 3 * latency))
    assert seen == [], f"requests matching no stage were access-logged: {seen!r}"

    # Repair: a $default stage logging to the same group now serves the same path.
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True,
                     AccessLogSettings=settings, Tags=_STAMP)
    ctx.on_cleanup(_drop(lambda: agw.delete_stage(ApiId=api_id, StageName="$default"),
                         "NotFoundException"))
    _warm(ctx, logs, group, root, f"{marker}-d")
    repaired = f"{marker}-r"
    status, body = _get(ctx, f"{root}/ping/{repaired}")
    assert (status, body) == (404, _NOT_FOUND), (
        f"with a $default stage the request answered {status!r} {body!r}, expected the "
        f"integration's 404 {_NOT_FOUND!r}"
    )
    _, after = _wait_record(ctx, logs, group, repaired)
    assert [(r["stage"], r["status"], r["path"]) for r in after] == [
        ("$default", "404", f"/ping/{repaired}")
    ], f"with a $default stage the request was logged as {after!r}"
    assert _records(logs, group, stray[0]) == [], (
        "the request sent before the $default stage existed was logged after the fact"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
