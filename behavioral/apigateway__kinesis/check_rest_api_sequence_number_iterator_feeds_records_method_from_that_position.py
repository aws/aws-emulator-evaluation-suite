"""rest-api-sequence-number-iterator-feeds-records-method-from-that-position."""

from __future__ import annotations

import base64
import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-sequence-number-iterator-feeds-records-method-from-that-position"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_TAG = {"sim2real": "apigw-kinesis-seq-iterator"}
_STAGE = "seq"
_ITERATOR_MAPPING = (
    "{\n"
    "  \"StreamName\": \"$input.params('stream-name')\",\n"
    "  \"ShardId\": \"$input.params('shard-id')\",\n"
    "  \"ShardIteratorType\": \"$input.params('position')\",\n"
    "  \"StartingSequenceNumber\": \"$input.params('sequence')\"\n"
    "}"
)
_RECORDS_MAPPING = "{\"ShardIterator\": \"$input.params('Shard-Iterator')\"}"


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An iterator the sharditerator method mints at or after a sequence number, handed to the
    records method's GetRecords, reads the shard from that record or the one after it on.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")

    stream, stream_arn, shard_id = _single_shard_stream(ctx, kinesis)
    role_arn = _reader_role(ctx, iam, stream_arn)
    written = []
    for n in range(3):
        data = ctx.unique_name(f"sim2real-seq{n}-")
        seq = kinesis.put_record(StreamName=stream, Data=data.encode(), PartitionKey="one")[
            "SequenceNumber"
        ]
        written.append((seq, data))
    assert [int(s) for s, _ in written] == sorted(int(s) for s, _ in written), (
        f"one partition key's sequence numbers must increase, got {[s for s, _ in written]!r}"
    )

    api_id = apigw.create_rest_api(name=ctx.unique_name("sim2real-xsvc-seq-"), tags=_TAG)["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = [r for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"][0]["id"]
    named = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="{stream-name}")["id"]
    for part, action, params, mapping in (
        (
            "sharditerator",
            "GetShardIterator",
            ["querystring.shard-id", "querystring.position", "querystring.sequence"],
            _ITERATOR_MAPPING,
        ),
        ("records", "GetRecords", ["header.Shard-Iterator"], _RECORDS_MAPPING),
    ):
        leaf = apigw.create_resource(restApiId=api_id, parentId=named, pathPart=part)["id"]
        wanted = {"method.request.path.stream-name": True}
        wanted.update({f"method.request.{p}": True for p in params})
        apigw.put_method(
            restApiId=api_id,
            resourceId=leaf,
            httpMethod="GET",
            authorizationType="AWS_IAM",
            requestParameters=wanted,
        )
        apigw.put_integration(
            restApiId=api_id,
            resourceId=leaf,
            httpMethod="GET",
            type="AWS",
            integrationHttpMethod="POST",
            uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/{action}",
            credentials=role_arn,
            requestParameters={
                "integration.request.header.Content-Type": "'application/x-amz-json-1.1'"
            },
            requestTemplates={"application/json": mapping},
            passthroughBehavior="NEVER",
        )
        apigw.put_method_response(
            restApiId=api_id, resourceId=leaf, httpMethod="GET", statusCode="200"
        )
        apigw.put_integration_response(
            restApiId=api_id, resourceId=leaf, httpMethod="GET", statusCode="200"
        )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = f"{ctx.api_url(api_id, _STAGE)}/{stream}"

    middle = written[1][0]
    for position, expected in (
        ("AT_SEQUENCE_NUMBER", written[1:]),
        ("AFTER_SEQUENCE_NUMBER", written[2:]),
    ):
        query = f"shard-id={shard_id}&position={position}&sequence={middle}"
        status, body = _get_when_ready(ctx, f"{base}/sharditerator?{query}", {})
        assert status == 200, f"{position} iterator answered {status}: {body[:300]!r}"
        iterator = json.loads(body).get("ShardIterator")
        assert isinstance(iterator, str) and iterator, f"no {position} iterator in {body[:300]!r}"
        read = _read_via_api(ctx, f"{base}/records", iterator)
        assert read == expected, (
            f"{position} {middle!r} must read {expected!r} in sequence order, read {read!r}"
        )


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


def _single_shard_stream(ctx, kinesis):
    """(name, ARN, shard id) of a new provisioned one-shard stream that serves data calls."""
    name = ctx.unique_name("sim2real-xsvc-seq-")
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
    assert len(shards) == 1, f"a ShardCount=1 stream lists {len(shards)} shards"
    return name, arn, shards[0]["ShardId"]


def _reader_role(ctx, iam, stream_arn):
    """ARN of a new role API Gateway may assume, allowed to read the stream alone."""
    name = ctx.unique_name("sim2real-xsvc-seq-")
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
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["kinesis:GetShardIterator", "kinesis:GetRecords"],
                "Resource": stream_arn,
            }
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="read", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="read"), "NoSuchEntity")
    )
    return arn


def _signed_get(ctx, url, headers):
    """(status, text) of one SigV4-signed GET to the stage with extra ``headers``."""
    frozen = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    sent = {"Content-Type": "application/json", **headers}
    req = AWSRequest(method="GET", url=url, headers=sent)
    SigV4Auth(frozen, "execute-api", ctx.region).add_auth(req)
    resp = requests.get(url, headers=dict(req.headers.items()), timeout=30, verify=ctx.http_verify)
    return resp.status_code, resp.text


def _get_when_ready(ctx, url, headers):
    """GET until the new stage and role reach Kinesis; at most 10 attempts with backoff."""
    pause = 2.0
    deadline = time.monotonic() + _budget(ctx, 150.0)
    for _ in range(10):
        status, body = _signed_get(ctx, url, headers)
        warming = status in (403, 500) or "AccessDeniedException" in body
        if not warming or time.monotonic() + pause > deadline:
            return status, body
        time.sleep(pause)
        pause = min(pause * 1.7, 20.0)
    return status, body


def _read_via_api(ctx, url, iterator):
    """(sequence, data) of each record the records method returns, following its iterator."""
    out = []
    deadline = time.monotonic() + _budget(ctx, 60.0)
    while True:
        status, body = _get_when_ready(ctx, url, {"Shard-Iterator": iterator})
        assert status == 200, f"records method answered {status}: {body[:300]!r}"
        page = json.loads(body)
        assert "Records" in page, f"records method returned no Records member: {body[:300]!r}"
        out.extend(
            (rec["SequenceNumber"], base64.b64decode(rec["Data"]).decode())
            for rec in page["Records"]
        )
        iterator = page["NextShardIterator"]
        if out and not page["Records"] and page.get("MillisBehindLatest") == 0:
            return out
        assert time.monotonic() < deadline, f"the records method never reached the tip: {out!r}"
        if not page["Records"]:
            time.sleep(1)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
