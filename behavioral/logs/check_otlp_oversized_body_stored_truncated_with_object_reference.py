"""otlp-oversized-body-stored-truncated-with-object-reference."""

from __future__ import annotations

import base64
import binascii
import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "otlp-oversized-body-stored-truncated-with-object-reference"
GROUP = "otlp-ingest"
SERVICES = ["logs"]

_MARK = "...[TRUNCATED]"
_ONE_MIB = 1024 * 1024
_PREFIX_FLOOR = _ONE_MIB // 4
_REFERENCE_FIELD = "@ptr.$['body']"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An OTLP log record whose body pushes the event past 1 MB is accepted whole, stored under 1 MB
    with its body cut to a leading prefix of at least 256 KiB marked truncated, and its record gains
    a base64 body reference distinct from the record's own pointer.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-OTLPEndpoint.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-otlp-big-")
    stream = "big"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    original = "".join(f"<{n:06d}:oversized-otlp-body-piece>" for n in range(46000))
    assert len(original.encode()) > 1_400_000, f"body is only {len(original)} bytes"
    status, raw = _ingest(ctx, logs, group, stream, original, "kept-small")
    assert status == 200, f"oversized record: expected HTTP 200, got {status}: {raw[:300]!r}"
    assert json.loads(raw) == {}, f"oversized record: expected a full success, got {raw[:300]!r}"

    message = _first_message(ctx, logs, group, stream)
    assert len(message.encode()) <= _ONE_MIB, f"stored event is {len(message.encode())} bytes"
    event = json.loads(message)
    body = event["body"]
    assert body.endswith(_MARK), f"stored body does not end with {_MARK!r}: ends {body[-60:]!r}"
    prefix = body[: -len(_MARK)]
    assert _PREFIX_FLOOR <= len(prefix) < len(original), (
        f"kept prefix is {len(prefix)} chars of a {len(original)}-char body; expected at least"
        f" {_PREFIX_FLOOR} and fewer than all"
    )
    assert original.startswith(prefix), f"kept prefix diverges from the sent body: {prefix[-80:]!r}"
    assert event["attributes"] == {"probe": "kept-small"}, f"attributes: {event['attributes']!r}"

    pointer, record = _record_of(ctx, logs, group)
    assert record.get("body") == body, "the record's body field differs from the stored event"
    reference = record.get(_REFERENCE_FIELD)
    assert isinstance(reference, str) and reference, (
        f"expected a non-empty {_REFERENCE_FIELD} field, record fields are {sorted(record)!r}"
    )
    try:
        decoded = base64.b64decode(reference, validate=True)
    except binascii.Error as exc:
        raise AssertionError(
            f"{_REFERENCE_FIELD} is not base64 ({len(reference)} chars): {exc}"
        ) from None
    assert decoded and all(32 <= c < 127 for c in decoded), (
        f"{_REFERENCE_FIELD} decodes to {len(decoded)} bytes that are not all printable ASCII"
    )
    assert reference != pointer, f"{_REFERENCE_FIELD} repeats the record's own @ptr"


def _ingest(ctx, logs, group: str, stream: str, text: str, probe: str) -> tuple[int, bytes]:
    """POST one OTLP/JSON log record with a string body and one attribute, SigV4-signed."""
    url = ctx.service_url(f"https://logs.{ctx.region}.amazonaws.com") + "/v1/logs"
    rec = {"timeUnixNano": str(time.time_ns()), "severityText": "INFO",
           "body": {"stringValue": text},
           "attributes": [{"key": "probe", "value": {"stringValue": probe}}]}
    data = json.dumps({"resourceLogs": [{"resource": {}, "scopeLogs": [
        {"scope": {"name": "size-probe"}, "logRecords": [rec]}]}]}).encode()
    req = AWSRequest(method="POST", url=url, data=data, headers={
        "Content-Type": "application/json", "x-aws-log-group": group, "x-aws-log-stream": stream})
    SigV4Auth(logs._request_signer._credentials.get_frozen_credentials(), "logs",
              ctx.region).add_auth(req)
    ready = req.prepare()
    wire = urllib.request.Request(ready.url, data=data, headers=dict(ready.headers), method="POST")
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    try:
        with urllib.request.urlopen(wire, timeout=120, context=tls) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def _budget(cap: float) -> float:
    return time.monotonic() + cap


def _first_message(ctx, logs, group: str, stream: str) -> str:
    deadline = _budget(min(240.0, max(10.0, (ctx.time_left() or 300.0) - 90.0)))
    while True:
        events = logs.get_log_events(logGroupName=group, logStreamName=stream,
                                     startFromHead=True)["events"]
        if events:
            return events[0]["message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the oversized record never reached stream {stream!r}")
        time.sleep(2)


def _record_of(ctx, logs, group: str) -> tuple[str, dict]:
    """Find the group's one record through a Logs Insights query; return its @ptr and GetLogRecord."""
    deadline = _budget(min(150.0, max(20.0, (ctx.time_left() or 300.0) - 40.0)))
    while True:
        now = int(time.time())
        qid = logs.start_query(logGroupNames=[group], startTime=now - 3600, endTime=now + 600,
                               queryString="fields @ptr | limit 1")["queryId"]
        while True:
            res = logs.get_query_results(queryId=qid)
            if res["status"] not in ("Scheduled", "Running"):
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"query still {res['status']} at the deadline")
            time.sleep(1)
        if res["status"] == "Complete" and res["results"]:
            row = {f["field"]: f["value"] for f in res["results"][0]}
            return row["@ptr"], logs.get_log_record(logRecordPointer=row["@ptr"])["logRecord"]
        if time.monotonic() > deadline:
            raise AssertionError(f"query ended {res['status']} with {len(res['results'])} rows")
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
