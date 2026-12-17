"""web-function-console-output-lands-in-its-centralized-and-local-log-groups."""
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

CHECK = "web-function-console-output-lands-in-its-centralized-and-local-log-groups"
GROUP = "observability"
SERVICES = ["lambda-web", "logs"]

_ENDPOINT = "site"
_READY_WAIT_S = 300.0
_LOG_WAIT_S = 600.0
_LOG_PREFIX = "/aws/lambda/web/"
_ISO_MS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z")

# The marker comes from the revision's environment, so only this run's server can write it.
_SERVER_JS = """\
const http = require('node:http');
const marker = process.env.LOG_MARKER;
const [host, port] = (process.env.AWS_LAMBDA_HTTP_ENDPOINT || 'localhost:3000').split(':');
console.log(marker + ' boot');
http.createServer((req, res) => {
  console.log(marker + ' request ' + req.url);
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('logged ' + req.url);
}).listen(Number(port), host);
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


def _code_zip() -> bytes:
    """A deployment package holding only index.js."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("index.js", date_time=(2020, 1, 1, 0, 0, 0))
        info.external_attr = 0o644 << 16
        zf.writestr(info, _SERVER_JS)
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


def _parse(message: str) -> dict:
    """One log event's message, which Lambda writes as a JSON object per console line."""
    try:
        value = json.loads(message)
    except ValueError as exc:
        raise AssertionError(f"log event message is not JSON: {message!r}") from exc
    assert isinstance(value, dict), f"log event message is not a JSON object: {message!r}"
    return value


def _web_groups(logs, function_name: str) -> list[str]:
    """Every log group under the web-function prefix that belongs to ``function_name``."""
    own = f"{_LOG_PREFIX}{function_name}"
    names = []
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=_LOG_PREFIX):
        names += [g["logGroupName"] for g in page["logGroups"]
                  if g["logGroupName"] in (own, f"{own}.local")]
    return sorted(names)


def _events(logs, group: str, marker: str) -> list[dict]:
    """The events of ``group`` that carry ``marker``; an absent group reads as none."""
    out = []
    try:
        for page in logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"{marker}"'
        ):
            out += page["events"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return out


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:metrics", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A web function's console output at startup and per request reaches both its log group
    /aws/lambda/web/<name> and the .local companion once it has served a request.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/web-functions-logging.html
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    lw = ctx.client("lambda-web")
    logs = ctx.client("logs")
    role_name = ctx.unique_name("sim2real-xsvc-lwlog-role-")
    bucket = ctx.unique_name("sim2real-xsvc-lwlog-")
    function_name = ctx.unique_name("sim2real-xsvc-lwlog-fn-")
    marker = ctx.unique_name("mark-")
    group = f"{_LOG_PREFIX}{function_name}"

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
    iam.put_role_policy(RoleName=role_name, PolicyName="web-logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": [
                f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*",
                f"arn:aws:logs:*:{ctx.account}:log-group:{group}.local:*",
            ],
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
    version_id = s3.put_object(Bucket=bucket, Key="app.zip", Body=_code_zip())["VersionId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.delete_object(Bucket=bucket, Key="app.zip", VersionId=version_id),
        "NoSuchKey", "NoSuchVersion",
    ))

    # Registered before the function, so they run after its delete and catch a late flush.
    ctx.on_cleanup(lambda: _reap_log_groups(ctx, logs, [group, f"{group}.local"]))
    _create_function(
        lw,
        functionName=function_name,
        revisionConfig={
            "buildConfig": {
                "codeConfig": {"s3Object": {"bucket": bucket, "key": "app.zip"}},
                "runtimeConfig": {"runtime": "nodejs24.x"},
            },
            "serviceConfig": {"executionRoleArn": role_arn,
                              "environmentVariables": {"LOG_MARKER": marker}},
        },
        endpointConfig={"endpointName": _ENDPOINT, "endpointType": "HomeRegion",
                        "authType": "IamAuth"},
        tags={"sim2real": CHECK[:200]},
    )
    ctx.on_cleanup(lambda: _delete_function_and_wait(ctx, lw, function_name))

    endpoint = _poll(
        ctx,
        lambda: lw.get_web_function_endpoint(functionName=function_name, endpointName=_ENDPOINT),
        lambda e: e["state"] in ("Active", "Failed"), "the endpoint reaching a terminal state",
    )
    assert endpoint["state"] == "Active", (
        f"endpoint ended {endpoint['state']!r} ({endpoint.get('stateReason')!r}), expected Active"
    )

    url = ctx.endpoint_url(endpoint["domainName"]) + "/hello"
    _, headers, body = _poll(ctx, lambda: _signed_get(ctx, url), lambda r: r[0] == 200,
                             "a signed GET of the new endpoint being served")
    assert body == "logged /hello", f"the endpoint answered {body!r}, expected 'logged /hello'"
    request_id = headers.get("lambda-web-request-id", "")
    assert re.fullmatch(r"[A-Z0-9]{26}", request_id), (
        f"the answer's lambda-web-request-id header is {request_id!r}, expected 26 [A-Z0-9]"
    )

    names = _poll(ctx, lambda: _web_groups(logs, function_name),
                  lambda n: n == [group, f"{group}.local"],
                  "both of the function's log groups being listed", cap_s=_LOG_WAIT_S)
    boot_text, request_text = f"{marker} boot", f"{marker} request /hello"
    for name in names:
        events = _poll(
            ctx, lambda n=name: [_parse(e["message"]) for e in _events(logs, n, marker)],
            lambda ev: {e.get("message") for e in ev} >= {boot_text, request_text},
            f"the boot and request lines reaching {name}", cap_s=_LOG_WAIT_S,
        )
        for event in events:
            stamp = event.pop("timestamp", None)
            assert isinstance(stamp, str) and _ISO_MS.fullmatch(stamp), (
                f"{name}: event timestamp {stamp!r} is not an ISO 8601 UTC time to milliseconds"
            )
            if event.get("message") == boot_text:
                expected = {"level": "INFO", "message": boot_text, "region": ctx.region}
            else:
                expected = {"level": "INFO", "message": request_text, "requestId": request_id,
                            "endpointName": _ENDPOINT, "region": ctx.region}
            assert event == expected, f"{name}: log event {event!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
