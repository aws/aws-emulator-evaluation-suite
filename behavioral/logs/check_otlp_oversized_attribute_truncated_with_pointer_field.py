"""otlp-oversized-attribute-truncated-with-pointer-field."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "otlp-oversized-attribute-truncated-with-pointer-field"
GROUP = "otlp-ingestion"
SERVICES = ["logs"]

_BIG = "Q" * 1_250_000
_SMALL = "fits-in-one-event"
_NOTE = "N" * 4_000
_EVENT_LIMIT = 1_048_576
_MARKER = "...[TRUNCATED]"
_PTR_FIELD = "@ptr.$['attributes']['payload']"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _otlp_post(ctx, logs, group: str, stream: str, body_text: str, payload: str, ts_ms: int) -> int:
    """POST one OTLP/JSON log record with a payload and a note attribute, SigV4-signed for logs."""
    doc = {"resourceLogs": [{"resource": {"attributes": []}, "scopeLogs": [{
        "scope": {"name": "checkout"},
        "logRecords": [{
            "timeUnixNano": str(ts_ms * 1_000_000),
            "body": {"stringValue": body_text},
            "attributes": [
                {"key": "payload", "value": {"stringValue": payload}},
                {"key": "note", "value": {"stringValue": _NOTE}},
            ],
        }],
    }]}]}
    url = ctx.service_url(f"https://logs.{ctx.region}.amazonaws.com") + "/v1/logs"
    data = json.dumps(doc).encode()
    req = AWSRequest(method="POST", url=url, data=data, headers={
        "Content-Type": "application/json", "x-aws-log-group": group, "x-aws-log-stream": stream,
    })
    SigV4Auth(logs._request_signer._credentials, "logs", ctx.region).add_auth(req)
    resp = requests.post(url, data=data, headers=dict(req.headers), verify=ctx.http_verify, timeout=60)
    return resp.status_code


def _records_by_body(logs, group: str, start_s: int, want: int, budget_s: float = 240.0) -> dict:
    """Insights-query the group until ``want`` records show; map each body to (@ptr, GetLogRecord)."""
    deadline = time.monotonic() + budget_s
    while True:
        qid = logs.start_query(logGroupNames=[group], startTime=start_s, endTime=int(time.time()) + 60,
                               queryString="fields @ptr | limit 10")["queryId"]
        while True:
            resp = logs.get_query_results(queryId=qid)
            if resp["status"] not in ("Scheduled", "Running"):
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"the record query is still {resp['status']!r} after {budget_s}s")
            time.sleep(1)
        assert resp["status"] == "Complete", f"the record query ended {resp['status']!r}"
        ptrs = [f["value"] for row in resp["results"] for f in row if f["field"] == "@ptr"]
        if len(ptrs) >= want:
            pairs = [(p, logs.get_log_record(logRecordPointer=p)["logRecord"]) for p in ptrs]
            return {r.get("body"): (p, r) for p, r in pairs}
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(ptrs)} of {want} records visible after {budget_s}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An OTLP log record over 1 MB is stored near 1 MB with its largest attribute cut to a prefix
    ending in a truncation marker and an @ptr reference field for that path, while its smaller
    attribute and a record under 1 MB are kept whole.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch-OTLPEndpoint.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-otlp-")
    stream = "collector"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    now_ms = int(time.time() * 1000)
    small_status = _otlp_post(ctx, logs, group, stream, "small record", _SMALL, now_ms - 2_000)
    assert small_status == 200, f"the OTLP endpoint answered {small_status} for a small record"
    big_status = _otlp_post(ctx, logs, group, stream, "large record", _BIG, now_ms - 1_000)
    assert big_status == 200, f"the OTLP endpoint answered {big_status} for a record over 1 MB"

    records = _records_by_body(logs, group, now_ms // 1000 - 600, 2)
    assert set(records) == {"small record", "large record"}, f"stored record bodies were {sorted(records)!r}"

    small_ptr, small = records["small record"]
    assert small.get("attributes.payload") == _SMALL, f"small payload became {small.get('attributes.payload')!r}"
    assert small.get("attributes.note") == _NOTE, f"small record's note kept {len(small.get('attributes.note', ''))} chars"
    small_ptrs = sorted(k for k in small if k.startswith("@ptr."))
    assert small_ptrs == [], f"a record under 1 MB carries reference fields {small_ptrs!r}"

    big_ptr, big = records["large record"]
    kept = big.get("attributes.payload", "")
    assert kept.endswith(_MARKER), f"the oversized payload does not end in {_MARKER!r}: tail {kept[-60:]!r}"
    prefix = kept[: -len(_MARKER)]
    assert _BIG.startswith(prefix), f"the kept payload is not a prefix of the original: head {prefix[:30]!r}"
    assert 0.9 * _EVENT_LIMIT < len(prefix) < _EVENT_LIMIT, (
        f"the oversized payload kept {len(prefix)} chars; expected it cut to just under {_EVENT_LIMIT}"
    )
    assert big.get("attributes.note") == _NOTE, (
        f"the smaller attribute of the oversized record kept {len(big.get('attributes.note', ''))} of {len(_NOTE)} chars"
    )
    big_ptrs = sorted(k for k in big if k.startswith("@ptr."))
    assert big_ptrs == [_PTR_FIELD], f"the truncated record's reference fields were {big_ptrs!r}"
    ref = big[_PTR_FIELD]
    assert isinstance(ref, str) and len(ref) > 16, f"the reference field holds {type(ref).__name__} of length {len(str(ref))}"
    assert ref not in (big_ptr, small_ptr), "the reference field repeats a record pointer instead of naming the stored object"
    assert len(prefix) < len(big["@message"].encode()) <= _EVENT_LIMIT, (
        f"the stored @message is {len(big['@message'].encode())} bytes; expected it to hold the kept payload "
        f"and stay within {_EVENT_LIMIT}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
