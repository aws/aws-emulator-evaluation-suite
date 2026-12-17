"""discovery-enabled-and-disabled-clients-share-items-and-refusals-on-own-table."""
from __future__ import annotations

import json
import time
from urllib.parse import urlsplit

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "discovery-enabled-and-disabled-clients-share-items-and-refusals-on-own-table"
GROUP = "endpoint-discovery"
SERVICES = ["dynamodb"]

_AMZ_JSON = "application/x-amz-json-1.0"
_DISCOVERY_TARGET = "DynamoDB_20120810.DescribeEndpoints"


def _signed_discovery(ctx):
    """POST DescribeEndpoints, SigV4-signed by hand, to the Region's service URL."""
    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    url = ctx.service_url(f"https://dynamodb.{ctx.region}.amazonaws.com").rstrip("/") + "/"
    payload = b"{}"
    req = AWSRequest(
        method="POST",
        url=url,
        data=payload,
        headers={"Content-Type": _AMZ_JSON, "X-Amz-Target": _DISCOVERY_TARGET},
    )
    SigV4Auth(creds, "dynamodb", ctx.region).add_auth(req)
    return requests.post(
        url, data=payload, headers=dict(req.headers.items()), verify=ctx.http_verify, timeout=30
    )


def _record_sends(client, sink):
    """Append (operation, host) for every HTTP request this client puts on the wire."""

    def note(request, **_):
        target = request.headers.get("X-Amz-Target", b"")
        if isinstance(target, bytes):
            target = target.decode("ascii")
        sink.append((target.rsplit(".", 1)[-1], urlsplit(request.url).netloc))

    client.meta.events.register("before-send.dynamodb", note)


def _refusal(call):
    """Code, message and returned item of a call that must be refused; success raises."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"], exc.response.get("Item")
    raise AssertionError(f"the call was accepted, answering {out!r}")


def _until_active(ddb, name):
    deadline = time.monotonic() + 240
    while True:
        state = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if state == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table stayed {state!r} for 240 s")
        time.sleep(2)


def _remove_table(ddb, name):
    """Delete the table, then poll DescribeTable until it reports the table gone."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 150
    while True:
        try:
            ddb.describe_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("DescribeTable still finds the table 150 s after DeleteTable")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """DescribeEndpoints names one address with a positive whole-minute cache period; a client with
    SDK endpoint discovery on describes endpoints and sends every table request to that address,
    one with it off never describes them, and both see the same items and refused update.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_DescribeEndpoints.html
    Reference: https://docs.aws.amazon.com/sdkref/latest/guide/feature-endpoint-discovery.html
    """
    answer = _signed_discovery(ctx)
    assert answer.status_code == 200, (
        f"DescribeEndpoints answered {answer.status_code!r}: {answer.text[:300]!r}"
    )
    body = json.loads(answer.content)
    assert list(body) == ["Endpoints"] and len(body["Endpoints"]) == 1, (
        f"DescribeEndpoints body {body!r}"
    )
    (described,) = body["Endpoints"]
    assert sorted(described) == ["Address", "CachePeriodInMinutes"], f"endpoint {described!r}"
    minutes = described["CachePeriodInMinutes"]
    assert type(minutes) is int and minutes > 0, f"CachePeriodInMinutes {minutes!r}"
    served_host = urlsplit(ctx.endpoint_url(described["Address"])).netloc

    finding = ctx.client("dynamodb", config=Config(endpoint_discovery_enabled=True))
    fixed = ctx.client("dynamodb", config=Config(endpoint_discovery_enabled=False))
    finding_sends: list[tuple[str, str]] = []
    fixed_sends: list[tuple[str, str]] = []
    _record_sends(finding, finding_sends)
    _record_sends(fixed, fixed_sends)

    name = ctx.unique_name("sim2real-ddisc-")
    fixed.create_table(
        TableName=name,
        KeySchema=[
            {"AttributeName": "owner", "KeyType": "HASH"},
            {"AttributeName": "seq", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "owner", "AttributeType": "S"},
            {"AttributeName": "seq", "AttributeType": "N"},
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=name: _remove_table(fixed, t))
    _until_active(fixed, name)

    rows = [
        {"owner": {"S": "acct-9"}, "seq": {"N": "1"}, "rev": {"N": "1"}, "note": {"S": "alpha"}},
        {"owner": {"S": "acct-9"}, "seq": {"N": "2"}, "rev": {"N": "1"}, "tags": {"L": [{"S": "x"}, {"S": "y"}]}},
        {"owner": {"S": "acct-9"}, "seq": {"N": "3"}, "rev": {"N": "1"}, "blob": {"B": b"\x07\x00"}},
    ]
    finding.put_item(TableName=name, Item=rows[0])
    fixed.put_item(TableName=name, Item=rows[1])
    finding.put_item(TableName=name, Item=rows[2])

    query = {
        "TableName": name,
        "KeyConditionExpression": "#o = :o",
        "ExpressionAttributeNames": {"#o": "owner"},
        "ExpressionAttributeValues": {":o": {"S": "acct-9"}},
        "ConsistentRead": True,
    }
    seen_finding = finding.query(**query)["Items"]
    seen_fixed = fixed.query(**query)["Items"]
    assert seen_finding == rows, f"discovering client queried {seen_finding!r}, wrote {rows!r}"
    assert seen_fixed == seen_finding, (
        f"non-discovering client queried {seen_fixed!r}, discovering one {seen_finding!r}"
    )

    key = {"owner": {"S": "acct-9"}, "seq": {"N": "2"}}
    stale = {
        "TableName": name,
        "Key": key,
        "UpdateExpression": "SET note = :n, rev = :next",
        "ConditionExpression": "rev = :want",
        "ExpressionAttributeValues": {":n": {"S": "late"}, ":want": {"N": "7"}, ":next": {"N": "8"}},
        "ReturnValuesOnConditionCheckFailure": "ALL_OLD",
    }
    via_finding = _refusal(lambda: finding.update_item(**stale))
    via_fixed = _refusal(lambda: fixed.update_item(**stale))
    want = ("ConditionalCheckFailedException", "The conditional request failed", rows[1])
    assert via_finding == want, f"discovering client's stale update got {via_finding!r}"
    assert via_fixed == via_finding, (
        f"non-discovering client got {via_fixed!r}, discovering one {via_finding!r}"
    )
    for label, cl in (("discovering", finding), ("non-discovering", fixed)):
        kept = cl.get_item(TableName=name, Key=key, ConsistentRead=True)["Item"]
        assert kept == rows[1], f"{label} client reads {kept!r} after the refused updates"

    current = dict(stale, ExpressionAttributeValues={
        ":n": {"S": "late"}, ":want": {"N": "1"}, ":next": {"N": "2"}})
    current.pop("ReturnValuesOnConditionCheckFailure")
    finding.update_item(**current)
    updated = fixed.get_item(TableName=name, Key=key, ConsistentRead=True)["Item"]
    assert updated == dict(rows[1], note={"S": "late"}, rev={"N": "2"}), (
        f"the update with the current rev left {updated!r}"
    )

    described_ops = {op for op, _ in finding_sends}
    assert "DescribeEndpoints" in described_ops, (
        f"client with discovery on sent no DescribeEndpoints request; it sent {sorted(described_ops)!r}"
    )
    table_hosts = [h for op, h in finding_sends if op != "DescribeEndpoints"]
    assert table_hosts, "client with discovery on sent no table requests"
    elsewhere = sorted(set(table_hosts) - {served_host})
    assert not elsewhere, (
        f"discovering client sent table requests to {elsewhere!r}, not the described {served_host!r}"
    )
    fixed_discoveries = [s for s in fixed_sends if s[0] == "DescribeEndpoints"]
    assert not fixed_discoveries, (
        f"client with discovery off sent {len(fixed_discoveries)} DescribeEndpoints requests"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
