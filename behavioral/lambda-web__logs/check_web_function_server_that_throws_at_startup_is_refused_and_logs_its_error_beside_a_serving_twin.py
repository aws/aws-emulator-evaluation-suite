"""web-function-server-that-throws-at-startup-is-refused-and-logs-its-error-beside-a-serving-twin."""
from __future__ import annotations

import hashlib
import io
import json
import re
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "web-function-server-that-throws-at-startup-is-refused-and-logs-its-error-beside-a-serving-twin"
GROUP = "observability"
SERVICES = ["lambda-web", "logs"]

_ENDPOINT = "site"
_READY_WAIT_S = 300.0
_LOG_WAIT_S = 600.0
_LOG_PREFIX = "/aws/lambda/web/"
_INIT_ERROR = "Application.InitCodeError"
# The error page names the request id the response's lambda-web-request-id header carries.
_ERROR_PAGE = (
    "<!DOCTYPE html>\n<html>\n<head>\n    <title>HTTP Error 502</title>\n</head>\n<body>\n"
    "    <h1>502 Bad Gateway</h1>\n    <p>Request failed due to an application error.</p>\n"
    "    <p>Request ID: {request_id}</p>\n</body>\n</html>"
)
_ISO_MS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z")

# The marker comes from the revision's environment, so only this run's servers can write it. Both
# packages share the boot line; only the failing one throws before it listens.
_SERVING_JS = """\
const http = require('node:http');
const marker = process.env.LOG_MARKER;
const [host, port] = (process.env.AWS_LAMBDA_HTTP_ENDPOINT || 'localhost:3000').split(':');
console.log(marker + ' boot');
http.createServer((req, res) => {
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('up ' + req.url);
}).listen(Number(port), host);
"""
_THROWING_JS = """\
const marker = process.env.LOG_MARKER;
console.log(marker + ' boot');
throw new Error(marker + ' refused to start');
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tls_context(verify) -> ssl.SSLContext:
    """The TLS context ``ctx.http_verify`` asks for: a CA bundle path, the default trust, or off."""
    context = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _wait_s(ctx, cap_s: float) -> float:
    """A wait's length: ``cap_s``, cut to the runner's remaining time less a margin, floor 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _poll(ctx, observe, done, what: str, cap_s: float = _READY_WAIT_S):
    """The first ``observe()`` value ``done`` accepts; raises naming ``what`` and the last value."""
    deadline = time.monotonic() + _wait_s(ctx, cap_s)
    delay = 1.0
    while True:
        value = observe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in time; last value {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _stopped(logs, group: str) -> bool:
    """True once every environment that logged platform.initStart to ``group`` has logged its
    platform.spinDownReport; a group that does not exist has nothing still running."""
    started, stopped = set(), set()
    try:
        for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern='?"platform.initStart" ?"platform.spinDownReport"'
        ):
            for event in page["events"]:
                record = json.loads(event["message"])
                instance = record.get("record", {}).get("instanceId")
                if record.get("type") == "platform.initStart":
                    started.add(instance)
                elif record.get("type") == "platform.spinDownReport":
                    stopped.add(instance)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return started <= stopped


def _reap_log_groups(ctx, logs, names: list[str], quiet_s: float = 90.0) -> None:
    """Once every environment of the deleted functions has spun down, delete ``names`` until none
    has reappeared for ``quiet_s``: a stopping environment's last events recreate its groups."""
    deadline = time.monotonic() + _wait_s(ctx, 780.0)
    local_groups = [n for n in names if n.endswith(".local")]
    while not all(_stopped(logs, n) for n in local_groups):
        if time.monotonic() > deadline:
            raise AssertionError(f"environments logging to {local_groups!r} never spun down")
        time.sleep(20.0)  # poll-interval: an environment outlives its function's delete by minutes
    quiet_since = time.monotonic()
    while time.monotonic() - quiet_since < quiet_s:
        for name in names:
            groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
            if any(g["logGroupName"] == name for g in groups):
                quiet_since = time.monotonic()
                try:
                    logs.delete_log_group(logGroupName=name)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
        if time.monotonic() > deadline:
            raise AssertionError(f"log groups {names!r} kept reappearing after their delete")
        time.sleep(10.0)  # poll-interval: one read of each group per round over the quiet window


def _code_zip(source: str) -> bytes:
    """A deployment package holding only ``source`` as index.js."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("index.js", date_time=(2020, 1, 1, 0, 0, 0))
        info.external_attr = 0o644 << 16
        zf.writestr(info, source)
    return buf.getvalue()


def _delete_function_and_wait(ctx, lw, name: str) -> None:
    """Delete the web function and wait until it reads not found, so its role outlives it."""
    try:
        lw.delete_web_function(functionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _wait_s(ctx, 240.0)
    while True:
        try:
            state = lw.get_web_function(functionName=name)["state"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"web function still present in state {state!r} after its delete")
        time.sleep(2.0)


def _create_function(lw, attempts: int = 8, **kwargs):
    """CreateWebFunction, retried with backoff only while a new execution role is not assumable."""
    for attempt in range(attempts):
        try:
            return lw.create_web_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "ValidationException" and "role" in err["Message"].lower()
            if not propagating or attempt == attempts - 1:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError("unreachable")


def _signed_get(ctx, url: str):
    """A SigV4-signed (service ``lambda``) GET of ``url``: ``(status, lowercased headers, body)``."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url,
                     headers={"X-Amz-Content-SHA256": hashlib.sha256(b"").hexdigest()})
    SigV4Auth(creds, "lambda", ctx.region).add_auth(req)
    http_req = urllib.request.Request(url, method="GET", headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(http_req, timeout=30, context=_tls_context(ctx.http_verify)) as resp:  # noqa: S310
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, exc.read().decode()
    except urllib.error.URLError as exc:
        return None, {}, f"unreachable: {exc.reason}"


def _events(logs, group: str, pattern: str) -> list[dict]:
    """The JSON events of ``group`` matching the quoted ``pattern``; no group reads as none."""
    out = []
    try:
        for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"{pattern}"'
        ):
            for event in page["events"]:
                try:
                    out.append(json.loads(event["message"]))
                except ValueError as exc:
                    raise AssertionError(f"{group}: event is not JSON: {event['message']!r}") from exc
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return out


def _app_lines(logs, group: str, marker: str) -> list[dict]:
    """The console lines carrying ``marker``, without their per-event timestamp."""
    lines = []
    for event in _events(logs, group, marker):
        stamp = event.pop("timestamp", None)
        assert isinstance(stamp, str) and _ISO_MS.fullmatch(stamp), (
            f"{group}: event timestamp {stamp!r} is not an ISO 8601 UTC time to milliseconds"
        )
        lines.append(event)
    return lines


def _init_reports(logs, group: str, revision_id: str) -> list[dict]:
    """The outcome of each platform.initReport event ``group`` holds for ``revision_id``."""
    reports = []
    for event in _events(logs, group, "platform.initReport"):
        record = event.get("record", {})
        if event.get("type") == "platform.initReport" and record.get("revisionId") == revision_id:
            reports.append({k: record[k] for k in ("status", "errorType") if k in record})
    return reports


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:metrics",
      "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A web function whose server throws before it listens answers 502 InitCodeError, and its log
    groups carry its boot line, the thrown error and a failed initReport; a listening twin serves.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/web-functions-logging.html
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    lw = ctx.client("lambda-web")
    logs = ctx.client("logs")
    role_name = ctx.unique_name("sim2real-xsvc-lwboot-role-")
    bucket = ctx.unique_name("sim2real-xsvc-lwboot-")
    serving = ctx.unique_name("sim2real-xsvc-lwboot-ok-")
    throwing = ctx.unique_name("sim2real-xsvc-lwboot-bad-")
    marker = ctx.unique_name("mark-")

    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK[:200]}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role_name}", (
        f"CreateRole returned ARN {role_arn!r}, not the role's own ARN"
    )
    resources = []
    for fn in (serving, throwing):
        resources += [f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{_LOG_PREFIX}{fn}:*",
                      f"arn:aws:logs:*:{ctx.account}:log-group:{_LOG_PREFIX}{fn}.local:*"]
    iam.put_role_policy(RoleName=role_name, PolicyName="web-logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": resources,
        }],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="web-logs"), "NoSuchEntity",
    ))

    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": ["s3:GetObject", "s3:GetObjectVersion"],
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))
    domains, revisions = {}, {}
    # Registered before the functions, so it runs after their deletes and catches a late flush.
    groups = [f"{_LOG_PREFIX}{fn}{suffix}" for fn in (serving, throwing) for suffix in ("", ".local")]
    ctx.on_cleanup(lambda names=groups: _reap_log_groups(ctx, logs, names))
    for fn, key, source in ((serving, "serving.zip", _SERVING_JS),
                            (throwing, "throwing.zip", _THROWING_JS)):
        version_id = s3.put_object(Bucket=bucket, Key=key, Body=_code_zip(source))["VersionId"]
        ctx.on_cleanup(_teardown(
            lambda k=key, v=version_id: s3.delete_object(Bucket=bucket, Key=k, VersionId=v),
            "NoSuchKey", "NoSuchVersion",
        ))
        created = _create_function(
            lw,
            functionName=fn,
            revisionConfig={
                "buildConfig": {
                    "codeConfig": {"s3Object": {"bucket": bucket, "key": key}},
                    "runtimeConfig": {"runtime": "nodejs24.x"},
                },
                "serviceConfig": {"executionRoleArn": role_arn,
                                  "environmentVariables": {"LOG_MARKER": marker}},
            },
            endpointConfig={"endpointName": _ENDPOINT, "endpointType": "HomeRegion",
                            "authType": "IamAuth"},
            tags={"sim2real": CHECK[:200]},
        )
        ctx.on_cleanup(lambda f=fn: _delete_function_and_wait(ctx, lw, f))
        revisions[fn] = created["revision"]["revisionId"]
    for fn in (serving, throwing):
        endpoint = _poll(
            ctx,
            lambda f=fn: lw.get_web_function_endpoint(functionName=f, endpointName=_ENDPOINT),
            lambda e: e["state"] in ("Active", "Failed"), "an endpoint reaching a terminal state",
        )
        assert endpoint["state"] == "Active", (
            f"endpoint ended {endpoint['state']!r} ({endpoint.get('stateReason')!r}), expected Active"
        )
        domains[fn] = ctx.endpoint_url(endpoint["domainName"]) + "/start"

    # Positive control: the twin that listens is served.
    _, _, body = _poll(ctx, lambda: _signed_get(ctx, domains[serving]), lambda r: r[0] == 200,
                       "a signed GET of the serving twin being served")
    assert body == "up /start", f"the serving twin answered {body!r}, expected 'up /start'"

    # The failing function answers once its domain resolves; each attempt reads only as far as
    # an answer that names its error type, or a 200 that the assertions below then refuse.
    status, headers, body = _poll(
        ctx, lambda: _signed_get(ctx, domains[throwing]),
        lambda r: r[0] == 200 or "lambda-web-error-type" in r[1],
        "the throwing function's endpoint answering",
    )
    request_id = headers.get("lambda-web-request-id", "")
    assert re.fullmatch(r"[A-Z0-9]{26}", request_id), (
        f"the error answer's lambda-web-request-id header is {request_id!r}, expected 26 [A-Z0-9]"
    )
    expected_page = _ERROR_PAGE.format(request_id=request_id)
    got = (status, headers.get("lambda-web-error-type"), body)
    assert got == (502, _INIT_ERROR, expected_page), (
        f"the throwing function answered {got!r}, expected {(502, _INIT_ERROR, expected_page)!r}"
    )

    boot = {"level": "INFO", "message": f"{marker} boot", "region": ctx.region}
    thrown = {"level": "ERROR", "region": ctx.region,
              "message": f"{_INIT_ERROR}: could not load customer code: {marker} refused to start"}
    for fn, app_lines, init in (
        (serving, [boot], {"status": "success"}),
        (throwing, [boot, thrown], {"status": "failure", "errorType": _INIT_ERROR}),
    ):
        for group in (f"{_LOG_PREFIX}{fn}", f"{_LOG_PREFIX}{fn}.local"):
            lines = _poll(
                ctx, lambda g=group: _app_lines(logs, g, marker),
                lambda got_lines, want=app_lines: all(w in got_lines for w in want),
                f"the application lines reaching {group}", cap_s=_LOG_WAIT_S,
            )
            # An environment may start more than once; each start writes the same lines.
            distinct = sorted({json.dumps(line, sort_keys=True) for line in lines})
            wanted = sorted({json.dumps(line, sort_keys=True) for line in app_lines})
            assert distinct == wanted, (
                f"{group}: application lines {lines!r}, expected only {app_lines!r}"
            )
            reports = _poll(
                ctx, lambda g=group: _init_reports(logs, g, revisions[fn]), bool,
                f"the platform.initReport event reaching {group}", cap_s=_LOG_WAIT_S,
            )
            assert all(r == init for r in reports), (
                f"{group}: platform.initReport outcomes {reports!r}, expected each {init!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
