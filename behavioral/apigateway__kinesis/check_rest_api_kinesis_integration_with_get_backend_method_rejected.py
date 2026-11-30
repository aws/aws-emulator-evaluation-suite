"""rest-api-kinesis-integration-with-get-backend-method-rejected."""

from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-kinesis-integration-with-get-backend-method-rejected"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_TAG_KEY = "sim2real"
_TAG_VALUE = "apigateway-kinesis-backend-verb"
_STAGE = "live"


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """Kinesis answers an AWS integration that calls PutRecord with HTTP GET with
    UnknownOperationException and stores nothing; the same mapping sent as POST puts the record.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    gateway = ctx.client("apigateway")
    stream, stream_arn, shard_id = _one_shard_stream(ctx, kinesis)
    role_arn = _gateway_role(ctx, stream_arn, ["kinesis:PutRecord"])

    api_id = gateway.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-verb-"), tags={_TAG_KEY: _TAG_VALUE}
    )["id"]
    ctx.on_cleanup(
        _unless_missing(lambda: gateway.delete_rest_api(restApiId=api_id), "NotFoundException")
    )
    root_id = next(
        r["id"] for r in gateway.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    template = (
        '{"StreamName": "%s", "Data": "$util.base64Encode($input.path(\'$.text\'))", '
        '"PartitionKey": "$input.path(\'$.key\')"}' % stream
    )
    by_verb = {}
    for verb in ("POST", "GET"):
        path = f"backend-{verb.lower()}"
        resource_id = gateway.create_resource(restApiId=api_id, parentId=root_id, pathPart=path)[
            "id"
        ]
        _put_record_method(gateway, api_id, resource_id, verb, ctx.region, role_arn, template)
        by_verb[verb] = (resource_id, path)
    gateway.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE)

    # Positive control first: the POST backend puts a record, which also proves the role works.
    post_text = ctx.unique_name("sim2real-post-")
    status, body = _call_until_authorized(
        ctx, "PUT", f"{base}/{by_verb['POST'][1]}", {"text": post_text, "key": "k-post"}
    )
    assert status == 200, f"the POST-backed method answered {status}: {body[:300]!r}"
    post_seq = json.loads(body)["SequenceNumber"]

    get_text = ctx.unique_name("sim2real-get-")
    status, body = _call_until_authorized(
        ctx, "PUT", f"{base}/{by_verb['GET'][1]}", {"text": get_text, "key": "k-get"}
    )
    assert (status, body.strip()) == (400, "<UnknownOperationException/>"), (
        f"a GET backend call to PutRecord must be refused 400 <UnknownOperationException/>, "
        f"got {status}: {body[:300]!r}"
    )

    datas = [r["Data"].decode() for r in _drain_shard(ctx, kinesis, stream, shard_id, [post_seq])]
    assert datas == [post_text], (
        f"the shard must hold only the POST-backed record {post_text!r}, holds {datas!r}"
    )

    # Restore: switch the refused integration to POST, redeploy, and send the identical request.
    gateway.update_integration(
        restApiId=api_id,
        resourceId=by_verb["GET"][0],
        httpMethod="PUT",
        patchOperations=[{"op": "replace", "path": "/httpMethod", "value": "POST"}],
    )
    gateway.create_deployment(restApiId=api_id, stageName=_STAGE)
    status, body = _call_until(
        ctx,
        "PUT",
        f"{base}/{by_verb['GET'][1]}",
        {"text": get_text, "key": "k-get"},
        done=lambda s, b: s == 200,
        what="the restored integration putting the record",
    )
    restored_seq = json.loads(body)["SequenceNumber"]
    records = _drain_shard(ctx, kinesis, stream, shard_id, [post_seq, restored_seq])
    seen = [(r["SequenceNumber"], r["Data"].decode(), r["PartitionKey"]) for r in records]
    assert seen == [(post_seq, post_text, "k-post"), (restored_seq, get_text, "k-get")], (
        f"after the restore the shard must hold both records in order, holds {seen!r}"
    )


def _put_record_method(gateway, api_id, resource_id, verb, region, role_arn, template):
    """A signed-only PUT method whose AWS integration calls Kinesis PutRecord with ``verb``."""
    gateway.put_method(
        restApiId=api_id, resourceId=resource_id, httpMethod="PUT", authorizationType="AWS_IAM"
    )
    gateway.put_integration(
        restApiId=api_id,
        resourceId=resource_id,
        httpMethod="PUT",
        type="AWS",
        integrationHttpMethod=verb,
        uri=f"arn:aws:apigateway:{region}:kinesis:action/PutRecord",
        credentials=role_arn,
        requestParameters={"integration.request.header.Content-Type": "'application/x-amz-json-1.1'"},
        requestTemplates={"application/json": template},
        passthroughBehavior="NEVER",
    )
    for code, pattern in (("200", ""), ("400", "4\\d{2}")):
        gateway.put_method_response(
            restApiId=api_id, resourceId=resource_id, httpMethod="PUT", statusCode=code
        )
        gateway.put_integration_response(
            restApiId=api_id,
            resourceId=resource_id,
            httpMethod="PUT",
            statusCode=code,
            selectionPattern=pattern,
        )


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
    name = ctx.unique_name("sim2real-xsvc-verb-")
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
    name = ctx.unique_name("sim2real-xsvc-verb-")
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
    """(status, text) of one SigV4-signed execute-api request carrying ``payload`` as JSON."""
    data = json.dumps(payload).encode()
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


def _call_until(ctx, method, url, payload, *, done, what):
    """Signed calls, backing off, until ``done(status, text)``; at most 10 attempts."""
    pause = 2.0
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    for _ in range(10):
        status, text = _signed(ctx, method, url, payload)
        if done(status, text):
            return status, text
        if time.monotonic() + pause > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    raise AssertionError(f"{what}: last answer {status}: {text[:300]!r}")


def _call_until_authorized(ctx, method, url, payload):
    """Signed calls until the new role is usable: no 403/5xx and no Kinesis denial."""

    def usable(status, text):
        return status not in (403, 500, 502, 503) and "AccessDeniedException" not in text

    return _call_until(
        ctx, method, url, payload, done=usable, what=f"{method} {url} reaching Kinesis"
    )


def _drain_shard(ctx, kinesis, stream, shard_id, must_include):
    """Every record on the shard up to the tip, once the ``must_include`` sequence numbers show."""
    deadline = time.monotonic() + _wait_s(ctx, 60.0)
    while True:
        iterator = kinesis.get_shard_iterator(
            StreamName=stream, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
        )["ShardIterator"]
        records = []
        while True:
            page = kinesis.get_records(ShardIterator=iterator, Limit=100)
            records.extend(page["Records"])
            iterator = page["NextShardIterator"]
            if not page["Records"] and page.get("MillisBehindLatest") == 0:
                break
        if set(must_include) <= {r["SequenceNumber"] for r in records}:
            return records
        assert time.monotonic() < deadline, (
            f"sequence numbers {sorted(must_include)!r} never all showed; read {len(records)}"
        )
        time.sleep(2)

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
