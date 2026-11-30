"""rest-api-get-records-method-reads-records-through-a-post-integration."""

from __future__ import annotations

import base64
import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-get-records-method-reads-records-through-a-post-integration"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_TAG_KEY = "sim2real"
_TAG_VALUE = "apigateway-kinesis-getrecords"
_STAGE = "reader"


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A GET /streams/{stream-name}/records method whose AWS integration POSTs GetRecords returns
    the records written to the shard, in sequence order with their data and partition keys.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    gateway = ctx.client("apigateway")
    stream, stream_arn, shard_id = _one_shard_stream(ctx, kinesis)
    role_arn = _gateway_role(ctx, stream_arn, ["kinesis:GetRecords"])

    written = [(ctx.unique_name(f"sim2real-rec{i}-"), f"pk-{i}") for i in range(3)]
    put = kinesis.put_records(
        StreamName=stream,
        Records=[{"Data": data.encode(), "PartitionKey": pk} for data, pk in written],
    )
    assert put["FailedRecordCount"] == 0, f"PutRecords failed some records: {put['Records']!r}"
    expected = [
        (entry["SequenceNumber"], data, pk) for entry, (data, pk) in zip(put["Records"], written)
    ]

    api_id = gateway.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-getrec-"), tags={_TAG_KEY: _TAG_VALUE}
    )["id"]
    ctx.on_cleanup(
        _unless_missing(lambda: gateway.delete_rest_api(restApiId=api_id), "NotFoundException")
    )
    records_id = _path_resources(gateway, api_id, ["streams", "{stream-name}", "records"])
    gateway.put_method(
        restApiId=api_id,
        resourceId=records_id,
        httpMethod="GET",
        authorizationType="AWS_IAM",
        requestParameters={
            "method.request.path.stream-name": True,
            "method.request.header.Shard-Iterator": True,
        },
    )
    gateway.put_integration(
        restApiId=api_id,
        resourceId=records_id,
        httpMethod="GET",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/GetRecords",
        credentials=role_arn,
        requestParameters={"integration.request.header.Content-Type": "'application/x-amz-json-1.1'"},
        requestTemplates={
            "application/json": '{"ShardIterator": "$input.params(\'Shard-Iterator\')", "Limit": 2}'
        },
        passthroughBehavior="WHEN_NO_TEMPLATES",
    )
    gateway.put_method_response(
        restApiId=api_id, resourceId=records_id, httpMethod="GET", statusCode="200"
    )
    gateway.put_integration_response(
        restApiId=api_id,
        resourceId=records_id,
        httpMethod="GET",
        statusCode="200",
        selectionPattern="",
    )
    gateway.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/streams/{stream}/records"

    iterator = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    seen = []
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    # Limit 2 makes the three records span pages, so NextShardIterator must be honoured too.
    while len(seen) < len(expected):
        status, body = _call_until_authorized(ctx, "GET", url, {"Shard-Iterator": iterator})
        assert status == 200, f"GET {url} answered {status}: {body[:300]!r}"
        page = json.loads(body)
        assert "Records" in page and "NextShardIterator" in page, (
            f"the GET method must return the GetRecords output, got {body[:300]!r}"
        )
        assert len(page["Records"]) <= 2, (
            f"the mapped Limit of 2 must cap a page, got {len(page['Records'])} records"
        )
        for rec in page["Records"]:
            seen.append(
                (rec["SequenceNumber"], base64.b64decode(rec["Data"]).decode(), rec["PartitionKey"])
            )
        iterator = page["NextShardIterator"]
        assert time.monotonic() < deadline, f"read only {seen!r} of {expected!r} in time"
        if not page["Records"]:
            time.sleep(1)
    assert seen == expected, (
        f"the method must return exactly the written records in sequence order: "
        f"expected {expected!r}, got {seen!r}"
    )


def _path_resources(gateway, api_id, parts):
    """Create the nested resources ``parts`` under the API root; the id of the deepest one."""
    parent = next(
        r["id"] for r in gateway.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    for part in parts:
        parent = gateway.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    return parent


def _unless_missing(undo, *gone_codes):
    """A teardown that tolerates only the resource's own not-found codes."""

    def teardown():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return teardown


def _wait_s(ctx, want):
    left = ctx.time_left()
    return want if left is None else max(1.0, min(want, left - 15.0))


def _one_shard_stream(ctx, kinesis):
    """(name, ARN, shard id) of a new one-shard stream once it is ACTIVE."""
    name = ctx.unique_name("sim2real-xsvc-getrec-")
    kinesis.create_stream(StreamName=name, ShardCount=1, Tags={_TAG_KEY: _TAG_VALUE})
    ctx.on_cleanup(
        _unless_missing(
            lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    while True:
        described = kinesis.describe_stream(StreamName=name)["StreamDescription"]
        if described["StreamStatus"] == "ACTIVE":
            break
        assert time.monotonic() < deadline, f"stream stayed {described['StreamStatus']!r}"
        time.sleep(2)
    # An ACTIVE stream can still answer not-found for a moment; data calls wait for ListShards.
    while True:
        try:
            shards = kinesis.list_shards(StreamName=name)["Shards"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in (
                "ResourceNotFoundException",
                "ResourceInUseException",
            ):
                raise
        assert time.monotonic() < deadline, "the ACTIVE stream never served ListShards"
        time.sleep(2)
    assert len(shards) == 1, f"a ShardCount=1 stream listed {len(shards)} shards"
    return name, described["StreamARN"], shards[0]["ShardId"]


def _gateway_role(ctx, stream_arn, actions):
    """ARN of a new role API Gateway assumes, allowed only ``actions`` on the stream."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-getrec-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "apigateway.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": _TAG_KEY, "Value": _TAG_VALUE}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_unless_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": stream_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="stream-access", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _unless_missing(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="stream-access"),
            "NoSuchEntity",
        )
    )
    return arn


def _signed(ctx, method, url, headers):
    """(status, text) of one bodiless SigV4-signed execute-api request with extra ``headers``."""
    sent = {"Content-Type": "application/json", **headers}
    creds = ctx.client("kinesis")._request_signer._credentials.get_frozen_credentials()
    request = AWSRequest(method=method, url=url, headers=sent)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(request)
    response = requests.request(
        method,
        url,
        headers=dict(request.headers.items()),
        timeout=30,
        verify=ctx.http_verify,
    )
    return response.status_code, response.text


def _call_until_authorized(ctx, method, url, headers):
    """Signed calls, backing off, until the new role is usable; at most 10 attempts."""
    pause = 2.0
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    for _ in range(10):
        status, text = _signed(ctx, method, url, headers)
        if status not in (403, 500, 502, 503) and "AccessDeniedException" not in text:
            return status, text
        if time.monotonic() + pause > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    raise AssertionError(f"{method} {url} never reached Kinesis: {status}: {text[:300]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
