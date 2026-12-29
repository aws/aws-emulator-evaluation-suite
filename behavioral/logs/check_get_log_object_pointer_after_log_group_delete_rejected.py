"""get-log-object-pointer-after-log-group-delete-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-log-object-pointer-after-log-group-delete-rejected"
GROUP = "large-log-object"
SERVICES = ["logs"]

# Past 1 MB per event, so the largest field is moved out to a large log object.
_PAYLOAD = "L" * 1_200_000
_REF_FIELD = "@ptr.$['attributes']['manifest']"


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises, quoting its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _assert_pointer(value, what: str) -> None:
    """A pointer is one non-blank token of plausible length; the model bounds an object pointer at 512."""
    size = len(value) if isinstance(value, str) else None
    assert isinstance(value, str) and 16 <= len(value) <= 512 and not any(c.isspace() for c in value), (
        f"{what} is a {type(value).__name__} of length {size}, expected one token of 16 to 512 characters"
    )


def _deadline(ctx, want: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (want if left is None else max(5.0, min(want, left - 60.0)))


def _send_otlp(ctx, group: str, stream: str) -> int:
    """POST one OTLP/JSON log record whose ``manifest`` attribute pushes it past 1 MB."""
    doc = {"resourceLogs": [{"resource": {"attributes": []}, "scopeLogs": [{
        "scope": {"name": "inventory"},
        "logRecords": [{
            "timeUnixNano": str(time.time_ns()),
            "body": {"stringValue": "nightly manifest"},
            "attributes": [{"key": "manifest", "value": {"stringValue": _PAYLOAD}}],
        }],
    }]}]}
    url = ctx.service_url(f"https://logs.{ctx.region}.amazonaws.com") + "/v1/logs"
    data = json.dumps(doc).encode()
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    signed = AWSRequest(method="POST", url=url, data=data, headers={
        "Content-Type": "application/json", "x-aws-log-group": group, "x-aws-log-stream": stream})
    SigV4Auth(creds, "logs", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, data=data, headers=dict(signed.headers), method="POST")
    with urllib.request.urlopen(req, context=_ssl_context(ctx.http_verify), timeout=60) as resp:
        return resp.status


def _record(ctx, logs, group: str, start_s: int) -> tuple[str, dict]:
    """The @ptr and GetLogRecord of the one record in ``group``, re-querying Insights until it shows."""
    deadline = _deadline(ctx, 180.0)
    while True:
        qid = logs.start_query(logGroupNames=[group], startTime=start_s,
                               endTime=int(time.time()) + 60, queryString="fields @ptr | limit 5")["queryId"]
        while True:
            out = logs.get_query_results(queryId=qid)
            if out["status"] not in ("Scheduled", "Running"):
                break
            assert time.monotonic() < deadline, f"the query stayed {out['status']!r} past its budget"
            time.sleep(1)
        assert out["status"] == "Complete", f"the query ended {out['status']!r}, not 'Complete'"
        ptrs = [f["value"] for row in out["results"] for f in row if f["field"] == "@ptr"]
        if ptrs:
            assert len(ptrs) == 1, f"one record was sent but the query matched {len(ptrs)}"
            _assert_pointer(ptrs[0], "the query's @ptr")
            return ptrs[0], logs.get_log_record(logRecordPointer=ptrs[0])["logRecord"]
        assert time.monotonic() < deadline, "the sent record never appeared in query results"
        time.sleep(2)


def _object_bytes(logs, pointer: str) -> bytes:
    stream = logs.get_log_object(logObjectPointer=pointer, unmask=True)["fieldStream"]
    return b"".join(event["fields"]["data"] for event in stream if "fields" in event)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """GetLogObject serves a large log object while its log group exists and refuses the same
    pointer with ResourceNotFoundException once that log group is deleted.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-llo-")
    stream = "manifests"
    start_s = int(time.time()) - 60

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    status = _send_otlp(ctx, group, stream)
    assert status == 200, f"the OTLP endpoint answered {status} for a record past 1 MB"

    record_ptr, record = _record(ctx, logs, group, start_s)
    refs = sorted(k for k in record if k.startswith("@ptr."))
    assert refs == [_REF_FIELD], f"the stored record carries reference fields {refs!r}"
    pointer = record[_REF_FIELD]
    _assert_pointer(pointer, "the record's large-object pointer")
    assert pointer != record_ptr, "the large-object pointer repeats the record's own @ptr"

    # The object becomes readable shortly after the record; until then it reads as not found.
    deadline = _deadline(ctx, 120.0)
    while True:
        try:
            content = _object_bytes(logs, pointer)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            assert time.monotonic() < deadline, "the large log object never became readable"
            time.sleep(2)
    # The object holds the whole field value, newline-terminated.
    assert content == _PAYLOAD.encode() + b"\n", (
        f"the object holds {len(content)} bytes, head {content[:20]!r} tail {content[-20:]!r}"
    )
    kept = record.get("attributes.manifest", "")
    assert 0 < len(kept) < len(_PAYLOAD), f"the inline field kept {len(kept)} of {len(_PAYLOAD)} chars"

    logs.delete_log_group(logGroupName=group)
    # A deletion reaches the object store shortly after the call returns.
    want = ("ResourceNotFoundException", "LogGroup doesn't exist.")
    deadline = _deadline(ctx, 90.0)
    served = 0
    while True:
        try:
            served = len(_object_bytes(logs, pointer))
            got = None
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
        if got == want:
            break
        assert time.monotonic() < deadline, (
            f"after the delete the pointer answered {got!r}; a served read held {served} bytes"
        )
        time.sleep(2)
    got = _refusal(lambda: _object_bytes(logs, pointer))
    assert got == want, f"the deleted group's object pointer was refused with {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
