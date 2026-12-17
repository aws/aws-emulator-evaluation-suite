"""duckdb-result-stream-decodes-typed-columns-and-resumes-by-range."""
from __future__ import annotations

import datetime
import decimal
import io
import re
import time

import pyarrow as pa
from behavioral_harness import tags

CHECK = "duckdb-result-stream-decodes-typed-columns-and-resumes-by-range"
GROUP = "query-results"
SERVICES = ["athena"]

_QUERY = (
    "SELECT * FROM (VALUES "
    "(1, 'alpha', CAST(19.99 AS DECIMAL(4,2)), DATE '2026-11-01'), "
    "(2, NULL, CAST(7.50 AS DECIMAL(4,2)), DATE '2026-11-02')"
    ") AS t(id, label, amount, day) ORDER BY id"
)
_END_OF_STREAM = b"\xff\xff\xff\xff\x00\x00\x00\x00"
_UUID = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"


def _wait_succeeded(ctx, athena, query_id: str) -> dict:
    """Poll GetQueryExecution until the query leaves QUEUED and RUNNING; return its Status."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 60.0)))
    while True:
        status = athena.get_query_execution(QueryExecutionId=query_id)["QueryExecution"]["Status"]
        if status["State"] not in ("QUEUED", "RUNNING"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {status['State']!r} when the wait ran out")
        time.sleep(2)


def _stream(athena, query_id: str, byte_range: str | None = None) -> tuple[bytes, dict]:
    """The body bytes and response of one GetQueryResultStream call."""
    kwargs = {"QueryExecutionId": query_id}
    if byte_range is not None:
        kwargs["Range"] = byte_range
    resp = athena.get_query_result_stream(**kwargs)
    return resp["Body"].read(), resp


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A DuckDB SELECT read through GetQueryResultStream is one Arrow IPC stream of typed columns
    with Athena type metadata and an end-of-stream marker, and two byte ranges rebuild it exactly.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/duckdb-query-results-read.html
    """
    athena = ctx.client("athena")
    workgroup = ctx.unique_name("sim2real-behav-arrow-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={"EngineVersion": {"SelectedEngineVersion": "DuckDB"},
                       "PublishCloudWatchMetricsEnabled": False},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        lambda: athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True))

    query_id = athena.start_query_execution(QueryString=_QUERY, WorkGroup=workgroup)[
        "QueryExecutionId"]
    assert re.match(_UUID, query_id), f"QueryExecutionId {query_id!r} is not a UUID"
    status = _wait_succeeded(ctx, athena, query_id)
    assert status["State"] == "SUCCEEDED", f"the SELECT ended {status!r}, expected SUCCEEDED"

    body, resp = _stream(athena, query_id)
    assert resp.get("ContentType") == "application/vnd.apache.arrow.stream", (
        f"ContentType was {resp.get('ContentType')!r}"
    )
    assert resp.get("AcceptRanges") == "bytes", f"AcceptRanges was {resp.get('AcceptRanges')!r}"
    length = resp["ResponseMetadata"]["HTTPHeaders"].get("content-length")
    assert length == str(len(body)), (
        f"Content-Length {length!r} does not match the {len(body)} bytes received"
    )
    assert body[:4] == b"\xff\xff\xff\xff", f"the stream opens with {body[:8].hex()!r}"
    assert body.endswith(_END_OF_STREAM), f"the stream ends with {body[-8:].hex()!r}"

    with pa.ipc.open_stream(io.BytesIO(body)) as reader:
        table = reader.read_all()
    schema = table.schema
    assert schema.names == ["id", "label", "amount", "day"], f"columns were {schema.names!r}"
    types = [str(schema.field(n).type) for n in schema.names]
    assert types == ["int32", "string", "decimal128(4, 2)", "date32[day]"], (
        f"Arrow types were {types!r}"
    )
    meta = {
        n: {k.decode(): v.decode() for k, v in (schema.field(n).metadata or {}).items()
            if k.startswith(b"ATHENA:")}
        for n in schema.names
    }
    assert meta == {
        "id": {"ATHENA:type": "INTEGER", "ATHENA:type_details": "INTEGER"},
        "label": {"ATHENA:type": "VARCHAR", "ATHENA:type_details": "VARCHAR"},
        "amount": {"ATHENA:type": "DECIMAL", "ATHENA:type_details": "DECIMAL(4,2)",
                   "ATHENA:type_precision": "4", "ATHENA:type_scale": "2"},
        "day": {"ATHENA:type": "DATE", "ATHENA:type_details": "DATE"},
    }, f"the columns' Athena field metadata was {meta!r}"
    rows = table.to_pylist()
    expected = [
        {"id": 1, "label": "alpha", "amount": decimal.Decimal("19.99"),
         "day": datetime.date(2026, 11, 1)},
        {"id": 2, "label": None, "amount": decimal.Decimal("7.50"),
         "day": datetime.date(2026, 11, 2)},
    ]
    assert rows == expected, f"decoded rows were {rows!r}"

    total = len(body)
    cut = total // 2
    head, head_resp = _stream(athena, query_id, f"bytes=0-{cut - 1}")
    tail, tail_resp = _stream(athena, query_id, f"bytes={cut}-")
    ranges = (head_resp.get("ContentRange"), tail_resp.get("ContentRange"))
    assert ranges == (f"bytes 0-{cut - 1}/{total}", f"bytes {cut}-{total - 1}/{total}"), (
        f"Content-Range answers were {ranges!r} for a {total}-byte stream cut at {cut}"
    )
    statuses = (head_resp["ResponseMetadata"]["HTTPStatusCode"],
                tail_resp["ResponseMetadata"]["HTTPStatusCode"])
    assert statuses == (206, 206), f"the range reads answered {statuses!r}"
    assert head + tail == body, (
        f"the two ranges rebuilt {len(head)}+{len(tail)} bytes that differ from the whole stream"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
