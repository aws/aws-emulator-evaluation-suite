"""otlp-signed-span-lands-in-header-named-log-group."""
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

CHECK = "otlp-signed-span-lands-in-header-named-log-group"
GROUP = "otlp-ingest"
SERVICES = ["iam", "logs", "xray"]

_STREAM = "checkout-service"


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


def _span_body(trace_id: str, span_id: str, service: str, start_ns: int, end_ns: int) -> bytes:
    """One OTLP/JSON server span under a resource naming ``service``."""
    span = {
        "traceId": trace_id, "spanId": span_id, "name": "GET /orders", "kind": 2,
        "startTimeUnixNano": str(start_ns), "endTimeUnixNano": str(end_ns),
    }
    resource = {"attributes": [{"key": "service.name", "value": {"stringValue": service}}]}
    doc = {"resourceSpans": [{"resource": resource,
                              "scopeSpans": [{"scope": {"name": "orders"}, "spans": [span]}]}]}
    return json.dumps(doc).encode()


def _export(url: str, region: str, creds: Credentials, body: bytes, group: str, tls):
    """POST ``body`` SigV4-signed for X-Ray, naming ``group`` and the stream; (status, headers)."""
    headers = {"Content-Type": "application/json", "x-aws-log-group": group,
               "x-aws-log-stream": _STREAM}
    signed = AWSRequest(method="POST", url=url, data=body, headers=headers)
    SigV4Auth(creds, "xray", region).add_auth(signed)
    req = urllib.request.Request(url, data=body, headers=dict(signed.headers.items()),
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def _role_credentials(ctx, iam, sts, group_arn: str) -> Credentials:
    """A role allowed to export spans and write them to ``group_arn``, and its session."""
    name = ctx.unique_name("sim2real-xsvc-otlp-writer-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned role ARN {arn!r}, not this account's role {name!r}"
    )
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "xray:PutTraceSegments", "Resource": "*"},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": [group_arn, f"{group_arn}:*"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="export-spans",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="export-spans"), "NoSuchEntity"))
    delay = 1.0
    for attempt in range(10):
        try:
            out = sts.assume_role(RoleArn=arn, RoleSessionName="otlp-writer")
        except ClientError as exc:
            # A new role's trust policy can take a few seconds to become assumable.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
            continue
        session_arn = out["AssumedRoleUser"]["Arn"]
        assert re.fullmatch(
            rf"arn:[^:]+:sts::{ctx.account}:assumed-role/{re.escape(name)}/otlp-writer",
            session_arn), f"assumed-role ARN for {name!r}: {session_arn!r}"
        c = out["Credentials"]
        assert all(c.get(k) for k in ("AccessKeyId", "SecretAccessKey", "SessionToken")), (
            "AssumeRole returned a session without a key id, secret or token"
        )
        return Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])
    raise AssertionError("unreachable")


def _spans(logs, group: str) -> list[dict]:
    """Every span event X-Ray wrote into ``group``, parsed."""
    out = []
    for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group):
        out.extend(json.loads(e["message"]) for e in page["events"])
    return out


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A SigV4-signed OTLP export naming a log group lands its span there, in the named stream.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-Transaction-Search-custom-log-group.html
    """
    iam, sts, logs = ctx.client("iam"), ctx.client("sts"), ctx.client("logs")
    url = ctx.service_url(f"https://xray.{ctx.region}.amazonaws.com") + "/v1/traces"
    tls = _tls(ctx.http_verify)
    group = ctx.unique_name("sim2real-xsvc-otlp-spans-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    creds = _role_credentials(ctx, iam, sts, group_arn)

    trace_id, span_id = os.urandom(16).hex(), os.urandom(8).hex()
    service = ctx.unique_name("orders-")
    end_ns = time.time_ns()
    start_ns = end_ns - 12_345_000
    body = _span_body(trace_id, span_id, service, start_ns, end_ns)

    delay = 1.0
    for attempt in range(10):
        status, headers, payload = _export(url, ctx.region, creds, body, group, tls)
        # Until the role's inline policy propagates, the export is refused for permissions.
        if status not in (400, 403) or attempt == 9:
            break
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    assert status == 200, (
        f"signed export answered {status} {headers.get('x-amzn-errortype')!r}: {payload[:200]!r}"
    )
    assert payload == b"", f"a fully accepted export carries no partial-success body: {payload!r}"

    deadline = time.monotonic() + 120
    mine: list[dict] = []
    while not mine:
        mine = [s for s in _spans(logs, group) if s.get("traceId") == trace_id]
        if not mine:
            assert time.monotonic() < deadline, f"no span with the exported traceId in {group!r}"
            time.sleep(2)
    assert len(mine) == 1, f"one exported span produced {len(mine)} log events"
    span = mine[0]
    assert span["spanId"] == span_id, f"spanId {span.get('spanId')!r} != exported {span_id!r}"
    assert span["name"] == "GET /orders", f"span name {span.get('name')!r}"
    assert span["kind"] == "SERVER", f"kind 2 was written as {span.get('kind')!r}, not 'SERVER'"
    assert span["resource"]["attributes"]["service.name"] == service, (
        f"resource service.name {span['resource']['attributes'].get('service.name')!r}"
    )
    assert int(span["startTimeUnixNano"]) == start_ns, f"start {span['startTimeUnixNano']!r}"
    assert int(span["durationNano"]) == end_ns - start_ns, (
        f"durationNano {span.get('durationNano')!r}, expected {end_ns - start_ns}"
    )

    streams = logs.describe_log_streams(logGroupName=group, logStreamNamePrefix=_STREAM)
    names = [s["logStreamName"] for s in streams["logStreams"]]
    assert names == [_STREAM], f"X-Ray wrote to streams {names!r}, expected only {_STREAM!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
