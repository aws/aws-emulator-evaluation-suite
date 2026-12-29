"""gzip-accepted-query-answer-crc32-covers-the-compressed-bytes."""
from __future__ import annotations

import gzip
import json
import zlib

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gzip-accepted-query-answer-crc32-covers-the-compressed-bytes"
GROUP = "http-surface"
SERVICES = ["dynamodb"]

_MEDIA = "application/x-amz-json-1.0"
_READINGS = 12


def _raw_call(ctx, base_url, operation, payload, accept_encoding):
    """One SigV4-signed JSON 1.0 POST; returns status, headers and the undecoded wire bytes."""
    env = ctx.subprocess_env()
    signer = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    target = base_url.rstrip("/") + "/"
    data = json.dumps(payload).encode("utf-8")
    req = AWSRequest(
        method="POST",
        url=target,
        data=data,
        headers={
            "Content-Type": _MEDIA,
            "X-Amz-Target": f"DynamoDB_20120810.{operation}",
            "Accept-Encoding": accept_encoding,
        },
    )
    SigV4Auth(signer, "dynamodb", ctx.region).add_auth(req)
    resp = requests.post(
        target, data=data, headers=dict(req.headers.items()), verify=ctx.http_verify,
        timeout=30, stream=True,
    )
    wire = resp.raw.read(decode_content=False)
    resp.close()
    return resp.status_code, resp.headers, wire


def _crc_matches(headers, wire, label):
    header = headers.get("x-amz-crc32")
    computed = zlib.crc32(wire) & 0xFFFFFFFF
    assert header == str(computed), (
        f"{label}: x-amz-crc32 {header!r}, CRC32 of the {len(wire)} bytes on the wire is {computed}"
    )


def _delete_table_and_wait(ddb, name):
    """Delete the table; only ResourceNotFoundException counts as already gone."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A Query answer sent to the discovered address with gzip accepted arrives gzip-encoded, its
    x-amz-crc32 covers the compressed bytes, and it decodes to the identity answer and the items.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Programming.LowLevelAPI.html
    Reference: https://docs.aws.amazon.com/sdk-for-ruby/v3/api/Aws/DynamoDB/Plugins/CRC32Validation/Handler.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-gzq-")
    ddb.create_table(
        TableName=name,
        KeySchema=[
            {"AttributeName": "sensor", "KeyType": "HASH"},
            {"AttributeName": "minute", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "sensor", "AttributeType": "S"},
            {"AttributeName": "minute", "AttributeType": "N"},
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=name: _delete_table_and_wait(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    written = []
    for minute in range(_READINGS):
        item = {
            "sensor": {"S": "boiler-3"},
            "minute": {"N": str(minute)},
            "log": {"S": f"minute {minute:02d}: " + "pressure nominal; valve closed. " * 40},
        }
        ddb.put_item(TableName=name, Item=item)
        written.append(item)

    (described,) = ddb.describe_endpoints()["Endpoints"]
    base = ctx.endpoint_url(described["Address"])
    query = {
        "TableName": name,
        "KeyConditionExpression": "sensor = :s",
        "ExpressionAttributeValues": {":s": {"S": "boiler-3"}},
        "ConsistentRead": True,
    }

    status, headers, packed = _raw_call(ctx, base, "Query", query, "gzip")
    assert status == 200, f"gzip-accepting Query answered {status!r}: {packed[:200]!r}"
    encoding = headers.get("Content-Encoding")
    assert encoding == "gzip", (
        f"gzip-accepting Query answered Content-Encoding {encoding!r}, {len(packed)} bytes"
    )
    assert headers.get("Content-Type") == _MEDIA, f"Content-Type {headers.get('Content-Type')!r}"
    _crc_matches(headers, packed, "gzip answer")
    unpacked = gzip.decompress(packed)
    assert len(packed) < len(unpacked), (
        f"compressed answer is {len(packed)} bytes, its decoded body {len(unpacked)}"
    )
    decoded = json.loads(unpacked)
    assert decoded == {"Items": written, "Count": _READINGS, "ScannedCount": _READINGS}, (
        f"decoded gzip answer holds keys {sorted(decoded)!r}, Count {decoded.get('Count')!r}, "
        f"minutes {[i.get('minute') for i in decoded.get('Items', [])]!r}"
    )

    status, headers, plain = _raw_call(ctx, base, "Query", query, "identity")
    assert status == 200, f"identity Query answered {status!r}: {plain[:200]!r}"
    encoding = headers.get("Content-Encoding")
    assert encoding is None, f"identity Query answered Content-Encoding {encoding!r}"
    _crc_matches(headers, plain, "identity answer")
    assert json.loads(plain) == decoded, (
        f"identity answer ({len(plain)} bytes) differs from the decoded gzip answer"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
