"""get-log-object-field-stream-returns-full-oversized-otlp-field."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-log-object-field-stream-returns-full-oversized-otlp-field"
GROUP = "data-plane"
SERVICES = ["logs"]

# Large enough that the OTLP record crosses the 1 MB event size and the field spills to a log object.
_BLOCKS = 150000
_MARKER = "...[TRUNCATED]"


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _send_otlp_record(ctx, group, stream, record):
    """POST one OTLP/JSON log record to the logs OTLP endpoint, SigV4-signed for `logs`."""
    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    url = ctx.service_url(f"https://logs.{ctx.region}.amazonaws.com") + "/v1/logs"
    payload = {
        "resourceLogs": [
            {
                "resource": {"attributes": []},
                "scopeLogs": [{"scope": {"name": "field-stream"}, "logRecords": [record]}],
            }
        ]
    }
    body = json.dumps(payload).encode("utf-8")
    signed = AWSRequest(
        method="POST",
        url=url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "x-aws-log-group": group,
            "x-aws-log-stream": stream,
        },
    )
    SigV4Auth(creds, "logs", ctx.region).add_auth(signed)
    prepared = signed.prepare()
    request = urllib.request.Request(
        prepared.url, data=body, headers=dict(prepared.headers), method="POST"
    )
    try:
        with urllib.request.urlopen(
            request, timeout=60, context=_ssl_context(ctx.http_verify)
        ) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def _deadline(ctx, cap):
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 60.0)))


def _record_of_stream(ctx, logs, group, stream):
    """The full log record of the one event in `stream`, read through an Insights query."""
    end = _deadline(ctx, 180.0)
    query = (
        f"fields @timestamp, @logStream | filter @logStream = '{stream}' | limit 5"
    )
    while True:
        now = int(time.time())
        qid = logs.start_query(
            logGroupNames=[group], startTime=now - 3600, endTime=now + 600, queryString=query
        )["queryId"]
        while True:
            res = logs.get_query_results(queryId=qid)
            if res["status"] not in ("Scheduled", "Running"):
                break
            if time.monotonic() > end:
                raise AssertionError(f"query never finished; last status {res['status']!r}")
            time.sleep(2)
        assert res["status"] == "Complete", f"query ended {res['status']!r}"
        pointers = [f["value"] for row in res["results"] for f in row if f["field"] == "@ptr"]
        if pointers:
            return logs.get_log_record(logRecordPointer=pointers[0])["logRecord"]
        if time.monotonic() > end:
            raise AssertionError(f"no event of stream {stream!r} was found by a query")
        time.sleep(2)


def _read_object(ctx, logs, pointer):
    """(event member names, concatenated `fields` data) of GetLogObject's fieldStream."""
    end = _deadline(ctx, 240.0)
    delay = 2.0
    for _ in range(10):
        try:
            resp = logs.get_log_object(logObjectPointer=pointer, unmask=True)
            break
        except ClientError as exc:
            # A log object written moments ago may not be readable yet.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            if time.monotonic() > end:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 30.0)
    else:
        raise AssertionError("GetLogObject never found the log object in 10 attempts")
    members, data = [], bytearray()
    for event in resp["fieldStream"]:
        members.extend(event)
        if "fields" in event:
            data += event["fields"]["data"]
    return members, bytes(data)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An OTLP log field that pushes its event past 1 MB is stored truncated with a log object
    reference, and GetLogObject streams the whole field back as `fields` events.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_GetLogObject.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-fieldstream-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: logs.delete_log_group(logGroupName=group))
    stream = "oversized"
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    seed = ctx.unique_name("v")
    original = "".join(f"{seed}-{i:07d};" for i in range(_BLOCKS))
    assert len(original) > 1_048_576, f"field is only {len(original)} bytes"
    record = {
        "timeUnixNano": str(time.time_ns()),
        "body": {
            "kvlistValue": {
                "values": [
                    {"key": "payload", "value": {"stringValue": original}},
                    {"key": "kind", "value": {"stringValue": "oversized"}},
                ]
            }
        },
    }
    status, answer = _send_otlp_record(ctx, group, stream, record)
    assert status == 200, f"OTLP POST answered HTTP {status}: {answer[:300]!r}"
    assert "partialSuccess" not in json.loads(answer or b"{}"), (
        f"OTLP POST reported a partial success: {answer[:300]!r}"
    )

    stored = _record_of_stream(ctx, logs, group, stream)
    ref_key = "@ptr.$['body']['payload']"
    assert ref_key in stored, (
        f"stored record carries no {ref_key!r} reference; its fields are {sorted(stored)!r}"
    )
    inline = stored.get("body.payload", "")
    assert stored.get("body.kind") == "oversized", (
        f"the small sibling field read back as {stored.get('body.kind')!r}"
    )
    kept = inline[: -len(_MARKER)] if inline.endswith(_MARKER) else None
    assert kept and original.startswith(kept), (
        f"inline payload ({len(inline)} bytes) ends {inline[-24:]!r}; expected a prefix of the "
        f"original followed by {_MARKER!r}"
    )

    members, data = _read_object(ctx, logs, stored[ref_key])
    assert members and set(members) == {"fields"}, (
        f"fieldStream carried event members {sorted(set(members))!r}, expected only 'fields'"
    )
    # The log object holds the whole field, newline-terminated, not only the excess.
    assert data == original.encode("utf-8") + b"\n", (
        f"log object holds {len(data)} bytes ending {data[-24:]!r}; the original field is "
        f"{len(original)} bytes ending {original[-24:]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
