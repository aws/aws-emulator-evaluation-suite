"""rest-api-put-record-hash-key-header-routes-by-range-and-past-max-rejected."""

from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-put-record-hash-key-header-routes-by-range-and-past-max-rejected"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_TAG = {"sim2real": "apigw-kinesis-hash-key"}
_STAGE = "route"
_TOP = 2**128 - 1
_MAPPING = (
    "{\n"
    "  \"StreamName\": \"$input.params('stream-name')\",\n"
    "  \"Data\": \"$util.base64Encode($input.path('$.data'))\",\n"
    '  "PartitionKey": "fixed",\n'
    "  \"ExplicitHashKey\": \"$input.params('Hash-Key')\"\n"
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
    """A record method mapping a Hash-Key header to ExplicitHashKey lands each record on the shard
    whose range holds the key, 0 and 2^128-1 alike; Kinesis refuses 2^128 and writes nothing.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_PutRecord.html
    """
    kinesis = ctx.client("kinesis")
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")

    stream, stream_arn, shards = _two_shard_stream(ctx, kinesis)
    role_arn = _put_role(ctx, iam, stream_arn)

    api_id = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-hkey-"), tags=_TAG)["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = [r for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"][0]["id"]
    named = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="{stream-name}")["id"]
    leaf = apigw.create_resource(restApiId=api_id, parentId=named, pathPart="record")["id"]
    apigw.put_method(
        restApiId=api_id,
        resourceId=leaf,
        httpMethod="PUT",
        authorizationType="AWS_IAM",
        requestParameters={
            "method.request.path.stream-name": True,
            "method.request.header.Hash-Key": True,
        },
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=leaf,
        httpMethod="PUT",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/PutRecord",
        credentials=role_arn,
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-amz-json-1.1'"
        },
        requestTemplates={"application/json": _MAPPING},
        passthroughBehavior="NEVER",
    )
    for code, pattern in (("200", None), ("400", "4\\d{2}")):
        apigw.put_method_response(restApiId=api_id, resourceId=leaf, httpMethod="PUT", statusCode=code)
        extra = {} if pattern is None else {"selectionPattern": pattern}
        apigw.put_integration_response(
            restApiId=api_id, resourceId=leaf, httpMethod="PUT", statusCode=code, **extra
        )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/{stream}/record"

    owner = {key: _owning_shard(shards, key) for key in (0, _TOP)}
    assert owner[0] != owner[_TOP], f"two shards must split the hash space, listed {shards!r}"

    markers = {}
    for key in (0, _TOP):
        markers[key] = ctx.unique_name("sim2real-hk-")
        status, body = _put_until_answered(ctx, url, markers[key], key)
        assert status == 200, f"Hash-Key {key} answered {status}: {body[:300]!r}"
        assert json.loads(body).get("ShardId") == owner[key], (
            f"Hash-Key {key} must land on {owner[key]!r}, got {body[:300]!r}"
        )

    past = _TOP + 1
    beyond = ctx.unique_name("sim2real-hk-past-")
    status, body = _signed_put(ctx, url, beyond, past)
    answer = json.loads(body)
    expected = (
        400,
        "InvalidArgumentException",
        "Invalid ExplicitHashKey. ExplicitHashKey must be in the range: [0, 2^128-1]. "
        f"Specified value was {past}",
    )
    got = (status, answer.get("__type"), answer.get("message"))
    assert got == expected, f"ExplicitHashKey 2^128: want {expected!r}, got {got!r}"

    for key in (0, _TOP):
        held = _read_shard(ctx, kinesis, stream, owner[key], markers[key])
        assert beyond not in held, f"the refused record landed on {owner[key]!r}: {held!r}"
        other = markers[_TOP if key == 0 else 0]
        assert other not in held, f"{owner[key]!r} also holds the other shard's record: {held!r}"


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


def _owning_shard(shards, key):
    owners = [
        s["ShardId"]
        for s in shards
        if int(s["HashKeyRange"]["StartingHashKey"]) <= key <= int(s["HashKeyRange"]["EndingHashKey"])
    ]
    assert len(owners) == 1, f"hash key {key} is owned by {owners!r}"
    return owners[0]


def _two_shard_stream(ctx, kinesis):
    """(name, ARN, shards) of a new provisioned two-shard stream that serves data calls."""
    name = ctx.unique_name("sim2real-xsvc-hkey-")
    kinesis.create_stream(StreamName=name, ShardCount=2, Tags=_TAG)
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
    deadline = time.monotonic() + _budget(ctx, 60.0)
    while True:
        try:
            shards = kinesis.list_shards(StreamName=name)["Shards"]
            break
        except ClientError as exc:
            # A just-ACTIVE stream can answer not-found to ListShards for a few seconds.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            assert time.monotonic() < deadline, "the ACTIVE stream never answered ListShards"
        time.sleep(2)
    assert len(shards) == 2, f"a ShardCount=2 stream lists {len(shards)} shards"
    return name, arn, shards


def _put_role(ctx, iam, stream_arn):
    """ARN of a new role API Gateway may assume, allowed PutRecord on the stream alone."""
    name = ctx.unique_name("sim2real-xsvc-hkey-")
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
        "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="route", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="route"), "NoSuchEntity")
    )
    return arn


def _signed_put(ctx, url, marker, hash_key):
    """(status, text) of one SigV4-signed PUT carrying ``marker`` and a Hash-Key header."""
    frozen = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    data = json.dumps({"data": marker}).encode()
    headers = {"Content-Type": "application/json", "Hash-Key": str(hash_key)}
    req = AWSRequest(method="PUT", url=url, data=data, headers=headers)
    SigV4Auth(frozen, "execute-api", ctx.region).add_auth(req)
    resp = requests.put(
        url, data=data, headers=dict(req.headers.items()), timeout=30, verify=ctx.http_verify
    )
    return resp.status_code, resp.text


def _put_until_answered(ctx, url, marker, hash_key):
    """PUT until the new stage and role reach Kinesis; at most 10 attempts with backoff."""
    pause = 2.0
    deadline = time.monotonic() + _budget(ctx, 150.0)
    for _ in range(10):
        status, body = _signed_put(ctx, url, marker, hash_key)
        warming = status in (403, 500) or "AccessDeniedException" in body
        if not warming or time.monotonic() + pause > deadline:
            return status, body
        time.sleep(pause)
        pause = min(pause * 1.7, 20.0)
    return status, body


def _read_shard(ctx, kinesis, stream, shard_id, want):
    """Decoded data of the shard's records, read until ``want`` is seen and the tip reached."""
    iterator = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    found = []
    deadline = time.monotonic() + _budget(ctx, 60.0)
    while True:
        page = kinesis.get_records(ShardIterator=iterator, Limit=100)
        found.extend(rec["Data"].decode() for rec in page["Records"])
        iterator = page["NextShardIterator"]
        if want in found and not page["Records"] and page.get("MillisBehindLatest") == 0:
            return found
        assert time.monotonic() < deadline, f"{shard_id!r} never yielded {want!r}; read {found!r}"
        if not page["Records"]:
            time.sleep(1)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
