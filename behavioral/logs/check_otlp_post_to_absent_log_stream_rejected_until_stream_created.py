"""otlp-post-to-absent-log-stream-rejected-until-stream-created."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "otlp-post-to-absent-log-stream-rejected-until-stream-created"
GROUP = "otlp-ingest"
SERVICES = ["logs"]

_MISSING_STREAM = "The specified log stream does not exist."
_INVALID_ARGUMENT = 3


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """The OTLP logs endpoint refuses a batch naming a log stream that does not exist, without
    creating it, and the identical batch is stored once that stream is created.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-OTLPEndpoint.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-otlp-stream-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))

    # Positive control: an existing stream in the same group takes a batch.
    logs.create_log_stream(logGroupName=group, logStreamName="present")
    status, raw = _send(ctx, logs, group, "present", "control-line")
    assert status == 200, f"control batch: expected HTTP 200, got {status}: {raw[:300]!r}"
    assert json.loads(raw) == {}, f"control batch: expected an empty answer, got {raw[:300]!r}"
    stored = _bodies(ctx, logs, group, "present", 1)
    assert stored == ["control-line"], f"control stream holds {stored!r}"

    late = "late-arrival"
    status, raw = _send(ctx, logs, group, late, "late-line")
    assert status == 400, f"absent stream: expected HTTP 400, got {status}: {raw[:300]!r}"
    got = _rpc_status(raw)
    assert got == (_INVALID_ARGUMENT, _MISSING_STREAM), (
        f"absent stream: expected {(_INVALID_ARGUMENT, _MISSING_STREAM)!r}, got {got!r}"
    )
    names = [s["logStreamName"] for s in _streams(logs, group)]
    assert late not in names, f"the refused batch created its stream: streams are {names!r}"

    logs.create_log_stream(logGroupName=group, logStreamName=late)
    status, raw = _send(ctx, logs, group, late, "late-line")
    assert status == 200, f"after create: expected HTTP 200, got {status}: {raw[:300]!r}"
    assert json.loads(raw) == {}, f"after create: expected an empty answer, got {raw[:300]!r}"
    stored = _bodies(ctx, logs, group, late, 1)
    assert stored == ["late-line"], f"created stream holds {stored!r}, wanted only the resent line"


def _send(ctx, logs, group: str, stream: str, line: str) -> tuple[int, bytes]:
    """POST one OTLP/JSON log record to the logs endpoint, signed with the client's credentials."""
    url = ctx.service_url(f"https://logs.{ctx.region}.amazonaws.com") + "/v1/logs"
    record = {"timeUnixNano": str(time.time_ns()), "body": {"stringValue": line}}
    batch = {"resourceLogs": [{"resource": {}, "scopeLogs": [
        {"scope": {"name": "stream-probe"}, "logRecords": [record]}]}]}
    data = json.dumps(batch).encode()
    req = AWSRequest(method="POST", url=url, data=data, headers={
        "Content-Type": "application/json", "x-aws-log-group": group, "x-aws-log-stream": stream})
    SigV4Auth(logs._request_signer._credentials.get_frozen_credentials(), "logs",
              ctx.region).add_auth(req)
    signed = req.prepare()
    out = urllib.request.Request(signed.url, data=data, headers=dict(signed.headers),
                                 method="POST")
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    try:
        with urllib.request.urlopen(out, timeout=60, context=tls) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def _rpc_status(raw: bytes) -> tuple[int | None, str | None]:
    """Decode the code (field 1) and message (field 2) of a protobuf google.rpc.Status."""
    code = message = None
    i = 0
    while i < len(raw):
        key, i = _varint(raw, i)
        field, wire = key >> 3, key & 7
        if wire == 0:
            value, i = _varint(raw, i)
            if field == 1:
                code = value
        elif wire == 2:
            size, i = _varint(raw, i)
            if field == 2:
                message = raw[i:i + size].decode("utf-8", "replace")
            i += size
        else:
            raise AssertionError(f"not a google.rpc.Status payload: {raw[:120]!r}")
    return code, message


def _varint(raw: bytes, i: int) -> tuple[int, int]:
    shift = value = 0
    while True:
        if i >= len(raw):
            raise AssertionError(f"truncated varint in {raw[:120]!r}")
        byte = raw[i]
        i += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, i
        shift += 7


def _streams(logs, group: str) -> list[dict]:
    found, token = [], None
    while True:
        kw = {"nextToken": token} if token else {}
        page = logs.describe_log_streams(logGroupName=group, **kw)
        found += page["logStreams"]
        token = page.get("nextToken")
        if not token:
            return found


def _bodies(ctx, logs, group: str, stream: str, want: int) -> list[str]:
    """Poll the stream until it holds ``want`` events; return each stored record's body."""
    deadline = time.monotonic() + min(120.0, max(10.0, (ctx.time_left() or 150.0) - 30.0))
    while True:
        events = logs.get_log_events(logGroupName=group, logStreamName=stream,
                                     startFromHead=True)["events"]
        if len(events) >= want:
            return [json.loads(e["message"])["body"] for e in events]
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {stream!r} held {len(events)} events, wanted {want}")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
