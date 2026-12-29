"""get-log-object-masked-read-of-large-object-not-found-rejected."""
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

CHECK = "get-log-object-masked-read-of-large-object-not-found-rejected"
GROUP = "large-log-object"
SERVICES = ["logs"]

# Past 1 MB per event, so the largest field is moved out to a large log object.
_PAYLOAD = "M" * 1_150_000
_REF_FIELD = "@ptr.$['attributes']['ledger']"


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
    """POST one OTLP/JSON log record whose ``ledger`` attribute pushes it past 1 MB."""
    doc = {"resourceLogs": [{"resource": {"attributes": []}, "scopeLogs": [{
        "scope": {"name": "billing"},
        "logRecords": [{
            "timeUnixNano": str(time.time_ns()),
            "body": {"stringValue": "invoice batch"},
            "attributes": [{"key": "ledger", "value": {"stringValue": _PAYLOAD}}],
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


def _read(logs, pointer: str, unmask: bool) -> bytes:
    fields = logs.get_log_object(logObjectPointer=pointer, unmask=unmask)["fieldStream"]
    return b"".join(event["fields"]["data"] for event in fields if "fields" in event)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """GetLogObject serves a large log object only with unmask=true: the same pointer read with the
    default unmask=false is refused with ResourceNotFoundException, and an unmasked read still serves.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-mask-")
    stream = "invoices"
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
            first = _read(logs, pointer, True)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            assert time.monotonic() < deadline, "the large log object never became readable"
            time.sleep(2)
    assert first == _PAYLOAD.encode() + b"\n", (
        f"the unmasked read returned {len(first)} bytes, tail {first[-20:]!r}"
    )

    got = _refusal(lambda: _read(logs, pointer, False))
    want = ("ResourceNotFoundException", "The requested log object could not be found.")
    assert got == want, f"the default-unmask read was answered {got!r}, expected {want!r}"

    again = _read(logs, pointer, True)
    assert again == first, f"after the refusal the unmasked read returned {len(again)} bytes"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
