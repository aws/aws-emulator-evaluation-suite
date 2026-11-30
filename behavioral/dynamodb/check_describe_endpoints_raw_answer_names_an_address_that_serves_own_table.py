"""describe-endpoints-raw-answer-names-an-address-that-serves-own-table."""
from __future__ import annotations

import base64
import json
import time
import zlib

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-endpoints-raw-answer-names-an-address-that-serves-own-table"
GROUP = "endpoint-discovery"
SERVICES = ["dynamodb"]

_JSON_10 = "application/x-amz-json-1.0"
_BLOB = b"\x00\x01discovered\xff"


def _post(ddb, region, base_url, operation, payload, verify):
    """Send one SigV4-signed awsJson1_0 POST and return the raw response."""
    body = json.dumps(payload).encode("utf-8")
    request = AWSRequest(
        method="POST",
        url=base_url.rstrip("/") + "/",
        data=body,
        headers={
            "Content-Type": _JSON_10,
            "X-Amz-Target": f"DynamoDB_20120810.{operation}",
            "Accept-Encoding": "identity",
        },
    )
    frozen = ddb._request_signer._credentials.get_frozen_credentials()
    SigV4Auth(frozen, "dynamodb", region).add_auth(request)
    return requests.post(
        request.url, data=body, headers=dict(request.headers.items()), verify=verify, timeout=30
    )


def _graded_body(resp, what):
    """Status, content type, request id and CRC32 of one answer; returns its decoded JSON."""
    assert resp.status_code == 200, f"{what}: status {resp.status_code!r}, body {resp.text[:300]!r}"
    ctype = resp.headers.get("Content-Type")
    assert ctype == _JSON_10, f"{what}: Content-Type {ctype!r}, expected {_JSON_10!r}"
    rid = resp.headers.get("x-amzn-RequestId") or ""
    assert rid.strip(), f"{what}: no x-amzn-RequestId header in {sorted(resp.headers)!r}"
    crc = resp.headers.get("x-amz-crc32")
    assert crc is not None, f"{what}: no x-amz-crc32 header in {sorted(resp.headers)!r}"
    want = zlib.crc32(resp.content) & 0xFFFFFFFF
    assert crc == str(want), f"{what}: x-amz-crc32 {crc!r} but the body's CRC32 is {want}"
    return json.loads(resp.content)


def _wait_active(ddb, name):
    deadline = time.monotonic() + 240
    while True:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table never reached ACTIVE; last status {status!r}")
        time.sleep(2)


def _drop_table(ddb, name):
    """Delete the table and wait until DescribeTable no longer finds it; other errors raise."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while True:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("table still present 120 s after DeleteTable")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A signed DescribeEndpoints POST answers 200 with a CRC32-checked body of one address and its
    cache period, and that address serves the caller's own table and the same discovery answer.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_DescribeEndpoints.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Programming.LowLevelAPI.html
    """
    ddb = ctx.client("dynamodb")
    regional = ctx.service_url(f"https://dynamodb.{ctx.region}.amazonaws.com")

    raw = _graded_body(_post(ddb, ctx.region, regional, "DescribeEndpoints", {}, ctx.http_verify),
                       "DescribeEndpoints")
    assert set(raw) == {"Endpoints"}, f"DescribeEndpoints body keys {sorted(raw)!r}"
    endpoints = raw["Endpoints"]
    assert isinstance(endpoints, list) and len(endpoints) == 1, (
        f"expected exactly one regional endpoint, got {endpoints!r}"
    )
    entry = endpoints[0]
    assert set(entry) == {"Address", "CachePeriodInMinutes"}, f"endpoint keys {sorted(entry)!r}"
    address, period = entry["Address"], entry["CachePeriodInMinutes"]
    assert isinstance(address, str) and address == address.strip() and address, (
        f"Address must be a bare non-empty host, got {address!r}"
    )
    assert "/" not in address, f"Address must carry no scheme or path, got {address!r}"
    assert isinstance(period, int) and not isinstance(period, bool) and period > 0, (
        f"CachePeriodInMinutes must be a positive JSON integer, got {period!r}"
    )
    discovered = ctx.endpoint_url(address)
    wrong = ctx.published_url_mismatch(discovered, labels=("dynamodb", ctx.region))
    assert wrong is None, f"discovered address is not this Region's DynamoDB endpoint: {wrong}"

    sdk = ddb.describe_endpoints()["Endpoints"]
    assert sdk == endpoints, f"SDK DescribeEndpoints {sdk!r} differs from the raw answer {endpoints!r}"

    table = ctx.unique_name("sim2real-disc-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    _wait_active(ddb, table)

    item = {
        "pk": {"S": "device#7"},
        "reading": {"N": "42"},
        "blob": {"B": _BLOB},
        "flags": {"L": [{"BOOL": True}, {"NULL": True}]},
        "meta": {"M": {"site": {"S": "north"}}},
    }
    ddb.put_item(TableName=table, Item=item)

    again = _graded_body(
        _post(ddb, ctx.region, discovered, "DescribeEndpoints", {}, ctx.http_verify),
        "DescribeEndpoints at the discovered address",
    )
    assert again == raw, f"the discovered address answers discovery with {again!r}, not {raw!r}"

    got = _graded_body(
        _post(ddb, ctx.region, discovered, "GetItem",
              {"TableName": table, "Key": {"pk": {"S": "device#7"}}, "ConsistentRead": True},
              ctx.http_verify),
        "GetItem at the discovered address",
    )
    wire_item = dict(item, blob={"B": base64.b64encode(_BLOB).decode("ascii")})
    assert got == {"Item": wire_item}, f"GetItem at the discovered address returned {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
