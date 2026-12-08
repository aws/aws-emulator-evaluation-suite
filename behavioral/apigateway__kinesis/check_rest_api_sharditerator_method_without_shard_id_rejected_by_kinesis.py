"""rest-api-sharditerator-method-without-shard-id-rejected-by-kinesis."""

from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-sharditerator-method-without-shard-id-rejected-by-kinesis"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_TAG = {"sim2real": "apigw-kinesis-no-shard-id"}
_STAGE = "probe"
_MAPPING = (
    "{\n"
    "  \"ShardId\": \"$input.params('shard-id')\",\n"
    '  "ShardIteratorType": "TRIM_HORIZON",\n'
    "  \"StreamName\": \"$input.params('stream-name')\"\n"
    "}"
)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A sharditerator method whose optional shard-id query is left out sends Kinesis an empty
    ShardId, which GetShardIterator refuses; with shard-id the iterator reads the shard.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")

    stream, stream_arn, shard_id = _stream_with_one_shard(ctx, kinesis)
    payload = ctx.unique_name("sim2real-payload-")
    kinesis.put_record(StreamName=stream, Data=payload.encode(), PartitionKey="pk")
    role_arn = _assumable_role(ctx, iam, stream_arn, "kinesis:GetShardIterator")

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-noshard-"), tags=_TAG
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    leaf = _nest(apigw, api_id, ("streams", "{stream-name}", "sharditerator"))
    apigw.put_method(
        restApiId=api_id,
        resourceId=leaf,
        httpMethod="GET",
        authorizationType="AWS_IAM",
        requestParameters={
            "method.request.path.stream-name": True,
            "method.request.querystring.shard-id": False,
        },
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=leaf,
        httpMethod="GET",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/GetShardIterator",
        credentials=role_arn,
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-amz-json-1.1'"
        },
        requestTemplates={"application/json": _MAPPING},
        passthroughBehavior="WHEN_NO_TEMPLATES",
    )
    for status_code, pattern in (("200", None), ("400", "4\\d{2}")):
        apigw.put_method_response(
            restApiId=api_id, resourceId=leaf, httpMethod="GET", statusCode=status_code
        )
        extra = {} if pattern is None else {"selectionPattern": pattern}
        apigw.put_integration_response(
            restApiId=api_id, resourceId=leaf, httpMethod="GET", statusCode=status_code, **extra
        )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = f"{ctx.api_url(api_id, _STAGE)}/streams/{stream}/sharditerator"

    # Positive control: the same method with shard-id mints an iterator Kinesis reads with.
    status, body = _once_ready(ctx, f"{base}?shard-id={shard_id}")
    assert status == 200, f"GET with shard-id answered {status}: {body[:300]!r}"
    minted = json.loads(body).get("ShardIterator")
    assert isinstance(minted, str) and minted, f"no ShardIterator returned: {body[:300]!r}"
    seen = _drain(ctx, kinesis, minted)
    assert payload in seen, f"the minted iterator did not read the put record; read {seen!r}"

    status, body = _signed_get(ctx, base)
    answer = json.loads(body)
    expected = (
        400,
        "ValidationException",
        "2 validation errors detected: Value '' at 'shardId' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [a-zA-Z0-9_.-]+; Value '' at "
        "'shardId' failed to satisfy constraint: Member must have length greater than or equal "
        "to 1",
    )
    got = (status, answer.get("__type"), answer.get("message"))
    assert got == expected, f"a GetShardIterator with an empty ShardId: want {expected!r}, got {got!r}"
    assert "ShardIterator" not in answer, f"the refused call still minted an iterator: {answer!r}"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, want_s):
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 30.0))


def _stream_with_one_shard(ctx, kinesis):
    """(name, ARN, shard id) of a new provisioned one-shard stream that serves data calls."""
    name = ctx.unique_name("sim2real-xsvc-noshard-")
    kinesis.create_stream(StreamName=name, ShardCount=1, Tags=_TAG)
    ctx.on_cleanup(
        _teardown(
            lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    arn = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]
    shards = _listed_shards(ctx, kinesis, name)
    assert len(shards) == 1, f"a ShardCount=1 stream lists {len(shards)} shards"
    return name, arn, shards[0]["ShardId"]


def _listed_shards(ctx, kinesis, name):
    """ListShards of a just-ACTIVE stream, which can answer not-found for a few seconds."""
    deadline = time.monotonic() + _budget(ctx, 60.0)
    while True:
        try:
            return kinesis.list_shards(StreamName=name)["Shards"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            assert time.monotonic() < deadline, "the ACTIVE stream never answered ListShards"
        time.sleep(2)


def _assumable_role(ctx, iam, stream_arn, action):
    """ARN of a new role API Gateway may assume, allowed ``action`` on the stream alone."""
    name = ctx.unique_name("sim2real-xsvc-noshard-")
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
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": action, "Resource": stream_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="iterator", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="iterator"), "NoSuchEntity"
        )
    )
    return arn


def _nest(apigw, api_id, parts):
    """Create ``parts`` as nested resources under the root; the id of the last one."""
    root = [r for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"]
    parent = root[0]["id"]
    for part in parts:
        parent = apigw.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    return parent


def _signed_get(ctx, url):
    """(status, text) of one SigV4-signed GET to the stage."""
    frozen = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method="GET", url=url, headers={"Content-Type": "application/json"})
    SigV4Auth(frozen, "execute-api", ctx.region).add_auth(req)
    resp = requests.get(url, headers=dict(req.headers.items()), timeout=30, verify=ctx.http_verify)
    return resp.status_code, resp.text


def _once_ready(ctx, url):
    """GET until the new stage and role answer from Kinesis; at most 10 attempts with backoff."""
    pause = 2.0
    deadline = time.monotonic() + _budget(ctx, 150.0)
    for _ in range(10):
        status, body = _signed_get(ctx, url)
        warming = status in (403, 500) or "AccessDeniedException" in body
        if not warming or time.monotonic() + pause > deadline:
            return status, body
        time.sleep(pause)
        pause = min(pause * 1.7, 20.0)
    return status, body


def _drain(ctx, kinesis, iterator):
    """Every record's data, decoded, from ``iterator`` up to the shard's current tip."""
    found = []
    deadline = time.monotonic() + _budget(ctx, 60.0)
    while True:
        page = kinesis.get_records(ShardIterator=iterator, Limit=100)
        found.extend(rec["Data"].decode() for rec in page["Records"])
        iterator = page["NextShardIterator"]
        if found and not page["Records"] and page.get("MillisBehindLatest") == 0:
            return found
        assert time.monotonic() < deadline, f"the shard read never reached its tip; read {found!r}"
        if not page["Records"]:
            time.sleep(1)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
