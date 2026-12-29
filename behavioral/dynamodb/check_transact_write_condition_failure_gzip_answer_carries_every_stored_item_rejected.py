"""transact-write-condition-failure-gzip-answer-carries-every-stored-item-rejected."""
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

CHECK = "transact-write-condition-failure-gzip-answer-carries-every-stored-item-rejected"
GROUP = "http-surface"
SERVICES = ["dynamodb"]

_JSON_TYPE = "application/x-amz-json-1.0"
_SLOTS = 4


def _signed_post(ctx, endpoint, operation, document, accept):
    """POST one hand-signed request; the body comes back exactly as it crossed the wire."""
    env = ctx.subprocess_env()
    keys = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    url = endpoint.rstrip("/") + "/"
    body = json.dumps(document).encode("utf-8")
    prepared = AWSRequest(
        method="POST",
        url=url,
        data=body,
        headers={
            "Content-Type": _JSON_TYPE,
            "X-Amz-Target": f"DynamoDB_20120810.{operation}",
            "Accept-Encoding": accept,
        },
    )
    SigV4Auth(keys, "dynamodb", ctx.region).add_auth(prepared)
    answer = requests.post(
        url, data=body, headers=dict(prepared.headers.items()), verify=ctx.http_verify,
        timeout=30, stream=True,
    )
    raw = answer.raw.read(decode_content=False)
    answer.close()
    return answer.status_code, answer.headers, raw


def _drop(ddb, table):
    """Delete the table and wait until it is gone; any code but not-found raises."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _transaction(table, condition, rewrite):
    return {
        "TransactItems": [
            {
                "Put": {
                    "TableName": table,
                    "Item": {"bin": {"S": f"bin-{slot}"}, "note": {"S": rewrite}},
                    "ConditionExpression": condition,
                    "ReturnValuesOnConditionCheckFailure": "ALL_OLD",
                }
            }
            for slot in range(_SLOTS)
        ]
    }


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A TransactionCanceledException answer with gzip accepted arrives gzip-encoded, CRC32 over the
    compressed bytes, holding each stored item; nothing is written, and attribute_exists writes all.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TransactWriteItems.html
    Reference: https://docs.aws.amazon.com/sdk-for-ruby/v3/api/Aws/DynamoDB/Plugins/CRC32Validation/Handler.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-gztx-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "bin", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "bin", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop(ddb, t))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    stored = []
    for slot in range(_SLOTS):
        item = {
            "bin": {"S": f"bin-{slot}"},
            "note": {"S": f"bin {slot} inventory: " + "four crates of washers, two of bolts. " * 30},
        }
        ddb.put_item(TableName=table, Item=item)
        stored.append(item)

    (entry,) = ddb.describe_endpoints()["Endpoints"]
    endpoint = ctx.endpoint_url(entry["Address"])
    refused = _transaction(table, "attribute_not_exists(bin)", "overwritten")

    status, headers, wire = _signed_post(ctx, endpoint, "TransactWriteItems", refused, "gzip")
    assert status == 400, f"the conflicting transaction answered {status!r}"
    encoding = headers.get("Content-Encoding")
    assert encoding == "gzip", f"refusal answered Content-Encoding {encoding!r}, {len(wire)} bytes"
    crc = headers.get("x-amz-crc32")
    assert crc == str(zlib.crc32(wire) & 0xFFFFFFFF), (
        f"x-amz-crc32 {crc!r} is not the CRC32 of the {len(wire)} compressed bytes"
    )
    error = json.loads(gzip.decompress(wire))
    reasons = ", ".join(["ConditionalCheckFailed"] * _SLOTS)
    want_message = (
        f"Transaction cancelled, please refer cancellation reasons for specific reasons [{reasons}]"
    )
    got = (error.get("__type"), error.get("Message"))
    assert got == (
        "com.amazonaws.dynamodb.v20120810#TransactionCanceledException", want_message
    ), f"refusal type and message {got!r}"
    want_reasons = [
        {"Code": "ConditionalCheckFailed", "Item": item, "Message": "The conditional request failed"}
        for item in stored
    ]
    assert error.get("CancellationReasons") == want_reasons, (
        f"CancellationReasons codes {[r.get('Code') for r in error.get('CancellationReasons', [])]!r}"
        f", keys {[sorted(r) for r in error.get('CancellationReasons', [])]!r}"
    )

    status, headers, plain = _signed_post(ctx, endpoint, "TransactWriteItems", refused, "identity")
    assert status == 400, f"identity copy of the conflicting transaction answered {status!r}"
    assert headers.get("Content-Encoding") is None, (
        f"identity refusal answered Content-Encoding {headers.get('Content-Encoding')!r}"
    )
    assert json.loads(plain) == error, "identity refusal differs from the decoded gzip refusal"

    for item in stored:
        kept = ddb.get_item(TableName=table, Key={"bin": item["bin"]}, ConsistentRead=True)
        assert kept.get("Item") == item, (
            f"{item['bin']['S']} reads note {kept.get('Item', {}).get('note')!r} after the refusal"
        )

    accepted = _transaction(table, "attribute_exists(bin)", "restocked")
    status, headers, wire = _signed_post(ctx, endpoint, "TransactWriteItems", accepted, "gzip")
    assert status == 200, f"attribute_exists transaction answered {status!r}: {wire[:200]!r}"
    body = gzip.decompress(wire) if headers.get("Content-Encoding") == "gzip" else wire
    assert json.loads(body) == {}, f"attribute_exists transaction answered {body[:200]!r}"
    for slot in range(_SLOTS):
        now = ddb.get_item(TableName=table, Key={"bin": {"S": f"bin-{slot}"}}, ConsistentRead=True)
        assert now.get("Item") == {"bin": {"S": f"bin-{slot}"}, "note": {"S": "restocked"}}, (
            f"bin-{slot} reads {now.get('Item')!r} after the accepted transaction"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
