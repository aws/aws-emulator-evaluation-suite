"""otlp-post-without-log-stream-header-rejected."""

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

CHECK = "otlp-post-without-log-stream-header-rejected"
GROUP = "otlp-ingest"
SERVICES = ["logs"]

_NO_DESTINATION = "Request headers for log stream cannot be null or empty"


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An OTLP logs batch that names its log group but no x-aws-log-stream header is refused with
    INVALID_ARGUMENT and stores nothing, while the same batch with the header is stored.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-OTLPEndpoint.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-otlp-hdr-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="only-stream")

    status, raw = _post(ctx, logs, {"x-aws-log-group": group}, "headerless-line")
    assert status == 400, f"no stream header: expected HTTP 400, got {status}: {raw[:300]!r}"
    got = _status_fields(raw)
    assert got == (3, _NO_DESTINATION), (
        f"no stream header: expected {(3, _NO_DESTINATION)!r}, got {got!r}"
    )

    # Legal neighbour: the identical batch carrying the stream header.
    status, raw = _post(ctx, logs, {"x-aws-log-group": group, "x-aws-log-stream": "only-stream"},
                        "addressed-line")
    assert status == 200, f"with stream header: expected HTTP 200, got {status}: {raw[:300]!r}"
    assert json.loads(raw) == {}, f"with stream header: expected an empty answer, got {raw[:300]!r}"

    held = _wait_for_lines(ctx, logs, group, "only-stream")
    assert held == ["addressed-line"], f"stream should hold only the addressed line, holds {held!r}"
    streams = _stream_names(logs, group)
    assert streams == ["only-stream"], f"the refused batch left a stream behind: {streams!r}"


def _post(ctx, logs, headers: dict, line: str) -> tuple[int, bytes]:
    """Send a one-record OTLP/JSON batch with the given routing headers, SigV4-signed."""
    target = ctx.service_url(f"https://logs.{ctx.region}.amazonaws.com") + "/v1/logs"
    rec = {"timeUnixNano": str(time.time_ns()), "body": {"stringValue": line}}
    data = json.dumps({"resourceLogs": [{"resource": {}, "scopeLogs": [
        {"scope": {"name": "header-probe"}, "logRecords": [rec]}]}]}).encode()
    aws_req = AWSRequest(method="POST", url=target, data=data,
                         headers={"Content-Type": "application/json", **headers})
    frozen = logs._request_signer._credentials.get_frozen_credentials()
    SigV4Auth(frozen, "logs", ctx.region).add_auth(aws_req)
    prepared = aws_req.prepare()
    http_req = urllib.request.Request(prepared.url, data=data, headers=dict(prepared.headers),
                                      method="POST")
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    try:
        with urllib.request.urlopen(http_req, timeout=60, context=tls) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def _status_fields(raw: bytes) -> tuple[int | None, str | None]:
    """Read google.rpc.Status field 1 (code) and field 2 (message) from protobuf bytes."""
    pos, code, message = 0, None, None
    while pos < len(raw):
        tag, pos = _read_varint(raw, pos)
        if tag & 7 == 0:
            value, pos = _read_varint(raw, pos)
            if tag >> 3 == 1:
                code = value
        elif tag & 7 == 2:
            length, pos = _read_varint(raw, pos)
            if tag >> 3 == 2:
                message = raw[pos:pos + length].decode("utf-8", "replace")
            pos += length
        else:
            raise AssertionError(f"answer is not a google.rpc.Status: {raw[:120]!r}")
    return code, message


def _read_varint(raw: bytes, pos: int) -> tuple[int, int]:
    result, shift = 0, 0
    while pos < len(raw):
        byte = raw[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if byte < 0x80:
            return result, pos
        shift += 7
    raise AssertionError(f"varint runs past the end of {raw[:120]!r}")


def _wait_for_lines(ctx, logs, group: str, stream: str) -> list[str]:
    """Bodies of the stream's stored records, once it holds at least one."""
    deadline = time.monotonic() + min(120.0, max(10.0, (ctx.time_left() or 150.0) - 30.0))
    while True:
        events = logs.get_log_events(logGroupName=group, logStreamName=stream,
                                     startFromHead=True)["events"]
        if events:
            return [json.loads(e["message"])["body"] for e in events]
        if time.monotonic() > deadline:
            raise AssertionError(f"no record reached stream {stream!r}")
        time.sleep(2)


def _stream_names(logs, group: str) -> list[str]:
    names, token = [], None
    while True:
        extra = {"nextToken": token} if token else {}
        page = logs.describe_log_streams(logGroupName=group, **extra)
        names += [s["logStreamName"] for s in page["logStreams"]]
        token = page.get("nextToken")
        if not token:
            return sorted(names)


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
