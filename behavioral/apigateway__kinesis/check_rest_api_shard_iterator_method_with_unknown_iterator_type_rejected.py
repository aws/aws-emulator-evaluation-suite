"""rest-api-shard-iterator-method-with-unknown-iterator-type-rejected."""

from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-shard-iterator-method-with-unknown-iterator-type-rejected"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_TAG_KEY = "sim2real"
_TAG_VALUE = "apigateway-kinesis-sharditerator"
_STAGE = "cursor"
_TEMPLATE = (
    '{"StreamName": "$input.params(\'stream-name\')", '
    '"ShardId": "$input.params(\'shard-id\')", '
    '"ShardIteratorType": "$input.params(\'type\')"}'
)
_ITERATOR_TYPES = "AFTER_SEQUENCE_NUMBER, LATEST, AT_TIMESTAMP, AT_SEQUENCE_NUMBER, TRIM_HORIZON"


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A GET sharditerator method whose AWS integration POSTs GetShardIterator mints an iterator
    Kinesis reads the shard with, and Kinesis refuses an iterator type outside its enum.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    gateway = ctx.client("apigateway")
    stream, stream_arn, shard_id = _one_shard_stream(ctx, kinesis)
    role_arn = _gateway_role(ctx, stream_arn, ["kinesis:GetShardIterator"])
    marker = ctx.unique_name("sim2real-cursor-")
    seq = kinesis.put_record(StreamName=stream, Data=marker.encode(), PartitionKey="p")[
        "SequenceNumber"
    ]

    api_id = gateway.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-iter-"), tags={_TAG_KEY: _TAG_VALUE}
    )["id"]
    ctx.on_cleanup(
        _unless_missing(lambda: gateway.delete_rest_api(restApiId=api_id), "NotFoundException")
    )
    iter_id = _path_resources(gateway, api_id, ["streams", "{stream-name}", "sharditerator"])
    gateway.put_method(
        restApiId=api_id,
        resourceId=iter_id,
        httpMethod="GET",
        authorizationType="AWS_IAM",
        requestParameters={
            "method.request.path.stream-name": True,
            "method.request.querystring.shard-id": True,
            "method.request.querystring.type": True,
        },
    )
    gateway.put_integration(
        restApiId=api_id,
        resourceId=iter_id,
        httpMethod="GET",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/GetShardIterator",
        credentials=role_arn,
        requestParameters={"integration.request.header.Content-Type": "'application/x-amz-json-1.1'"},
        requestTemplates={"application/json": _TEMPLATE},
        passthroughBehavior="WHEN_NO_TEMPLATES",
    )
    for code, pattern in (("200", ""), ("400", "4\\d{2}")):
        gateway.put_method_response(
            restApiId=api_id, resourceId=iter_id, httpMethod="GET", statusCode=code
        )
        gateway.put_integration_response(
            restApiId=api_id,
            resourceId=iter_id,
            httpMethod="GET",
            statusCode=code,
            selectionPattern=pattern,
        )
    gateway.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/streams/{stream}/sharditerator?shard-id={shard_id}"

    # Legal neighbour: TRIM_HORIZON mints an iterator that Kinesis itself reads the shard with.
    status, text = _call_until_authorized(ctx, "GET", f"{url}&type=TRIM_HORIZON", None)
    assert status == 200, f"GET sharditerator TRIM_HORIZON answered {status}: {text[:300]!r}"
    iterator = json.loads(text).get("ShardIterator")
    assert isinstance(iterator, str) and iterator, f"no ShardIterator in {text[:300]!r}"
    found = _read_until(ctx, kinesis, iterator, seq)
    assert (found["Data"].decode(), found["PartitionKey"]) == (marker, "p"), (
        f"the API-minted iterator must read the record put at {seq!r}, got {found!r}"
    )

    status, text = _signed(ctx, "GET", f"{url}&type=FROM_THE_START", None)
    refused = json.loads(text)
    expected_message = (
        "1 validation error detected: Value 'FROM_THE_START' at 'shardIteratorType' failed to "
        f"satisfy constraint: Member must satisfy enum value set: [{_ITERATOR_TYPES}]"
    )
    got = (status, refused.get("__type"), refused.get("message"))
    assert got == (400, "ValidationException", expected_message), (
        f"an unknown ShardIteratorType must be refused 400 ValidationException with "
        f"{expected_message!r}, got {got!r}"
    )


def _read_until(ctx, kinesis, iterator, sequence_number):
    """Follow ``iterator`` until the record at ``sequence_number`` comes back."""
    deadline = time.monotonic() + _wait_s(ctx, 60.0)
    while True:
        page = kinesis.get_records(ShardIterator=iterator, Limit=100)
        for rec in page["Records"]:
            if rec["SequenceNumber"] == sequence_number:
                return rec
        iterator = page["NextShardIterator"]
        assert time.monotonic() < deadline, f"no record at {sequence_number!r} in time"
        if not page["Records"]:
            time.sleep(1)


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
    name = ctx.unique_name("sim2real-xsvc-iter-")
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
    name = ctx.unique_name("sim2real-xsvc-iter-")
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


def _signed(ctx, method, url, payload):
    """(status, text) of one SigV4-signed execute-api request with ``payload`` as JSON, if any."""
    data = None if payload is None else json.dumps(payload).encode()
    creds = ctx.client("kinesis")._request_signer._credentials.get_frozen_credentials()
    request = AWSRequest(
        method=method, url=url, data=data, headers={"Content-Type": "application/json"}
    )
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(request)
    response = requests.request(
        method,
        url,
        data=data, headers=dict(request.headers.items()),
        timeout=30,
        verify=ctx.http_verify,
    )
    return response.status_code, response.text


def _call_until_authorized(ctx, method, url, payload):
    """Signed calls, backing off, until the new role is usable; at most 10 attempts."""
    pause = 2.0
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    for _ in range(10):
        status, text = _signed(ctx, method, url, payload)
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
