"""otlp-export-without-put-trace-segments-denied."""
from __future__ import annotations

import json
import os
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "otlp-export-without-put-trace-segments-denied"
GROUP = "otlp-ingest"
SERVICES = ["iam", "logs", "xray"]

_STREAM = "payments"
_POLICY = "span-writer"
_SESSION = "span-exporter"


def _tls(verify):
    """The TLS trust ``ctx.http_verify`` names: False unverified, a path that CA bundle."""
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _body(trace_id: str) -> bytes:
    now = time.time_ns()
    span = {"traceId": trace_id, "spanId": os.urandom(8).hex(), "name": "charge", "kind": 1,
            "startTimeUnixNano": str(now - 2_000_000), "endTimeUnixNano": str(now)}
    return json.dumps({"resourceSpans": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "payments"}}]},
        "scopeSpans": [{"scope": {"name": "payments"}, "spans": [span]}]}]}).encode()


def _post(url: str, region: str, creds: Credentials, body: bytes, group: str, tls):
    """Signed OTLP export into ``group``: (status, x-amzn-errortype, raw body)."""
    headers = {"Content-Type": "application/json", "x-aws-log-group": group,
               "x-aws-log-stream": _STREAM}
    req = AWSRequest(method="POST", url=url, data=body, headers=headers)
    SigV4Auth(creds, "xray", region).add_auth(req)
    http = urllib.request.Request(url, data=body, headers=dict(req.headers.items()), method="POST")
    try:
        with urllib.request.urlopen(http, timeout=30, context=tls) as resp:
            return resp.status, resp.headers.get("x-amzn-errortype"), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get("x-amzn-errortype"), exc.read()


def _status_message(raw: bytes) -> str:
    """The ``message`` (field 2) of the google.rpc.Status the endpoint returns on a refusal."""
    assert raw[:1] == b"\x12", f"refusal body is not a Status with a message field: {raw[:40]!r}"
    length, shift, i = 0, 0, 1
    while True:
        b = raw[i]
        length |= (b & 0x7F) << shift
        i += 1
        if not b & 0x80:
            break
        shift += 7
    return raw[i:i + length].decode()


def _accepted(url, region, creds, body, group, tls):
    """Export until IAM propagation lets it through: a bounded retry, at most 10 attempts."""
    delay = 1.0
    for attempt in range(10):
        status, kind, raw = _post(url, region, creds, body, group, tls)
        if status not in (400, 403) or attempt == 9:
            return status, kind, raw
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _assume(sts, arn: str) -> tuple[Credentials, str]:
    """A fresh session of role ``arn`` and its assumed-role ARN; a new trust policy can take
    seconds to admit it."""
    delay = 1.0
    for attempt in range(10):
        try:
            out = sts.assume_role(RoleArn=arn, RoleSessionName=_SESSION)
            c = out["Credentials"]
            creds = Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])
            return creds, out["AssumedRoleUser"]["Arn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _role(ctx, iam, label: str, statements: list[dict]) -> tuple[str, str]:
    """A role holding ``statements`` inline: (name, ARN)."""
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned role ARN {arn!r}, not this account's role {name!r}"
    )
    iam.put_role_policy(RoleName=name, PolicyName=_POLICY, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=_POLICY), "NoSuchEntity"))
    return name, arn


def _trace_ids(logs, group: str) -> set[str]:
    out = set()
    for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group):
        out.update(json.loads(e["message"]).get("traceId") for e in page["events"])
    return out


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The OTLP traces endpoint refuses a signed export from a role lacking xray:PutTraceSegments,
    even with log-group write access, and writes nothing, while a twin role holding it lands.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-Transaction-Search-custom-log-group.html
    """
    iam, sts, logs = ctx.client("iam"), ctx.client("sts"), ctx.client("logs")
    url = ctx.service_url(f"https://xray.{ctx.region}.amazonaws.com") + "/v1/traces"
    tls = _tls(ctx.http_verify)
    group = ctx.unique_name("sim2real-xsvc-otlp-deny-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    write_logs = {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                  "Resource": [group_arn, f"{group_arn}:*"]}
    put_segments = {"Effect": "Allow", "Action": "xray:PutTraceSegments", "Resource": "*"}
    control_name, control_arn = _role(ctx, iam, "otlp-ctl", [put_segments, write_logs])
    denied_name, denied_arn = _role(ctx, iam, "otlp-noxray", [write_logs])
    control, control_caller = _assume(sts, control_arn)
    denied, caller_arn = _assume(sts, denied_arn)
    for role_name, session_arn in ((control_name, control_caller), (denied_name, caller_arn)):
        assert re.fullmatch(
            rf"arn:[^:]+:sts::{ctx.account}:assumed-role/{re.escape(role_name)}/{_SESSION}",
            session_arn), f"assumed-role ARN for {role_name!r}: {session_arn!r}"

    control_trace, denied_trace = os.urandom(16).hex(), os.urandom(16).hex()
    status, kind, raw = _accepted(url, ctx.region, control, _body(control_trace), group, tls)
    assert status == 200, f"control export answered {status} {kind!r}: {raw[:200]!r}"

    status, kind, raw = _post(url, ctx.region, denied, _body(denied_trace), group, tls)
    expected = (
        f"User: {caller_arn} is not authorized to perform: xray:PutTraceSegments "
        "because no identity-based policy allows the xray:PutTraceSegments action"
    )
    got = (status, kind, _status_message(raw) if status != 200 else raw)
    assert got == (403, "AccessDeniedException", expected), f"export without the action: {got!r}"

    start = time.monotonic()
    while control_trace not in _trace_ids(logs, group):
        assert time.monotonic() - start < 120, "the control span never reached the log group"
        time.sleep(2)
    latency = time.monotonic() - start
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        seen = _trace_ids(logs, group)
        assert denied_trace not in seen, "the refused export's span was written anyway"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
