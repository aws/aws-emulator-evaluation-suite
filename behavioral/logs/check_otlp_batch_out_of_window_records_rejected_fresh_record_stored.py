"""otlp-batch-out-of-window-records-rejected-fresh-record-stored."""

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

CHECK = "otlp-batch-out-of-window-records-rejected-fresh-record-stored"
GROUP = "otlp-ingest"
SERVICES = ["logs"]

_NS_PER_HOUR = 3600 * 10**9


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """In one OTLP logs batch, a record over 14 days old and one over 2 hours ahead are rejected and
    counted in partial_success, while the batch's current record is stored; a later all-current
    batch is accepted in full, and once it is stored the stream holds only the two current records.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-OTLPEndpoint.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-otlp-window-")
    stream = "window"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    now = time.time_ns()
    records = [
        _record(now - 15 * 24 * _NS_PER_HOUR, "fifteen-days-old"),
        _record(now, "current"),
        _record(now + 3 * _NS_PER_HOUR, "three-hours-ahead"),
    ]
    status, raw = _export(ctx, logs, group, stream, records)
    assert status == 200, f"mixed batch: expected HTTP 200, got {status}: {raw[:400]!r}"
    answer = json.loads(raw)
    partial = answer.get("partial_success", answer.get("partialSuccess"))
    assert isinstance(partial, dict), f"mixed batch: expected a partial success, got {answer!r}"
    rejected = partial.get("rejected_log_records", partial.get("rejectedLogRecords"))
    assert rejected is not None and int(rejected) == 2, (
        f"expected 2 rejected log records, got {rejected!r} in {partial!r}"
    )
    detail = json.loads(partial.get("error_message", partial.get("errorMessage")) or "null")
    want = {"tooOldLogEventCount": 1, "tooNewLogEventCount": 1, "expiredLogEventCount": 0}
    assert detail == want, f"expected rejection counts {want!r}, got {detail!r}"

    status, raw = _export(ctx, logs, group, stream, [_record(time.time_ns(), "trailing")])
    assert status == 200, f"current-only batch: expected HTTP 200, got {status}: {raw[:400]!r}"
    assert json.loads(raw) == {}, f"current-only batch: expected a full success, got {raw[:400]!r}"

    stored = _stored_bodies(ctx, logs, group, stream, "trailing")
    assert stored == ["current", "trailing"], (
        f"only the two current records should be stored, found {stored!r}"
    )


def _record(ns: int, line: str) -> dict:
    return {"timeUnixNano": str(ns), "body": {"stringValue": line}}


def _export(ctx, logs, group: str, stream: str, records: list[dict]) -> tuple[int, bytes]:
    """POST an OTLP/JSON ExportLogsServiceRequest holding ``records``, SigV4-signed."""
    endpoint = ctx.service_url(f"https://logs.{ctx.region}.amazonaws.com") + "/v1/logs"
    payload = json.dumps({"resourceLogs": [{"resource": {}, "scopeLogs": [
        {"scope": {"name": "window-probe"}, "logRecords": records}]}]}).encode()
    signed = AWSRequest(method="POST", url=endpoint, data=payload, headers={
        "Content-Type": "application/json", "x-aws-log-group": group, "x-aws-log-stream": stream})
    keys = logs._request_signer._credentials.get_frozen_credentials()
    SigV4Auth(keys, "logs", ctx.region).add_auth(signed)
    ready = signed.prepare()
    request = urllib.request.Request(ready.url, data=payload, headers=dict(ready.headers),
                                     method="POST")
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    try:
        with urllib.request.urlopen(request, timeout=60, context=tls) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def _stored_bodies(ctx, logs, group: str, stream: str, last: str) -> list[str]:
    """Bodies stored in the stream, read once ``last`` is visible and two reads in a row agree."""
    deadline = time.monotonic() + min(120.0, max(10.0, (ctx.time_left() or 150.0) - 30.0))
    previous = None
    while True:
        events = logs.get_log_events(logGroupName=group, logStreamName=stream,
                                     startFromHead=True)["events"]
        bodies = sorted(json.loads(e["message"])["body"] for e in events)
        if last in bodies and bodies == previous:
            return bodies
        previous = bodies if last in bodies else None
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {stream!r} never settled with {last!r}: {bodies!r}")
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
