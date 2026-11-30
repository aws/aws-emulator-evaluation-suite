"""rest-stream-path-reads-records-through-shard-iterator-header."""

from __future__ import annotations

import base64
import json
import time

import requests

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-stream-path-reads-records-through-shard-iterator-header"

GROUP = "integrations"

SERVICES = ["apigateway", "kinesis"]

_TAG = {"sim2real": "rest-stream-read-path"}
_STAGE = "read"
_ITERATOR_TEMPLATE = (
    '{"StreamName": "$input.params(\'stream-name\')", '
    '"ShardId": "$input.params(\'shard-id\')", "ShardIteratorType": "TRIM_HORIZON"}'
)
_RECORDS_TEMPLATE = '{"ShardIterator": "$input.params(\'Shard-Iterator\')", "Limit": 2}'


def _teardown(undo, *not_found):
    """Cleanup for ``undo()``: the resource's own not-found codes pass, anything else raises."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bounded(ctx, want_s):
    left = ctx.time_left()
    return want_s if left is None else max(1.0, min(want_s, left - 15.0))


def _shards_once_listable(ctx, kinesis, stream):
    """The stream's shards, polled while ListShards still answers not-found just after ACTIVE."""
    deadline = time.monotonic() + _bounded(ctx, 60.0)
    while True:
        try:
            return kinesis.list_shards(StreamName=stream)["Shards"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("ResourceNotFoundException", "ResourceInUseException"):
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(f"ListShards on the ACTIVE stream kept answering {code}")
        time.sleep(2)


def _get(ctx, url, *, params=None, headers=None):
    """(status, body) of one SigV4-signed stage GET; status None when the connection fails."""
    creds = ctx.client("apigateway")._request_signer._credentials.get_frozen_credentials()
    sent = {"Content-Type": "application/json", **(headers or {})}
    full = requests.Request("GET", url, params=params).prepare().url
    signed = AWSRequest(method="GET", url=full, headers=sent)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    try:
        resp = requests.get(full, headers=dict(signed.headers), timeout=20, verify=ctx.http_verify)
    except requests.RequestException:
        return None, ""
    return resp.status_code, resp.text


def _get_json_until(ctx, url, key, what, *, params=None, headers=None, want_s=120.0):
    """The JSON object a stage GET returns once it holds ``key``; the role propagates meanwhile."""
    deadline = time.monotonic() + _bounded(ctx, want_s)
    while True:
        status, body = _get(ctx, url, params=params, headers=headers)
        try:
            parsed = json.loads(body) if status == 200 else None
        except ValueError:
            parsed = None
        if isinstance(parsed, dict) and key in parsed:
            return parsed
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}; last answer {status} {body[:300]!r}")
        time.sleep(2)


def _kinesis_get_method(ctx, ag, api_id, resource_id, action, template, role_arn):
    """A GET method on the resource mapped onto a Kinesis ``action`` sent over POST."""
    ag.put_method(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", authorizationType="AWS_IAM"
    )
    ag.put_integration(
        restApiId=api_id,
        resourceId=resource_id,
        httpMethod="GET",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/{action}",
        credentials=role_arn,
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-amz-json-1.1'"
        },
        requestTemplates={"application/json": template},
        passthroughBehavior="WHEN_NO_TEMPLATES",
    )
    ag.put_method_response(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", statusCode="200"
    )
    ag.put_integration_response(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", statusCode="200",
        selectionPattern="",
    )


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """Records written to a one-shard stream read back through a REST API whose path carries the
    stream name and whose Shard-Iterator header feeds GetRecords: every record, in sequence
    order, with its data and partition key, across the NextShardIterator chain.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_GetRecords.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")

    stream = ctx.unique_name("sim2real-xsvc-rdpath-")
    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags=_TAG)

    def drop_stream():
        kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True)
        kinesis.get_waiter("stream_not_exists").wait(
            StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 30}
        )

    ctx.on_cleanup(_teardown(drop_stream, "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)[
        "StreamDescriptionSummary"
    ]["StreamARN"]
    shards = _shards_once_listable(ctx, kinesis, stream)
    assert len(shards) == 1, f"a one-shard stream lists {len(shards)} shards"
    shard_id = shards[0]["ShardId"]

    written = []
    for i in range(3):
        payload = f"{ctx.unique_name('sim2real-xsvc-rdpath-data-')}-{i}"
        key = f"pk-{i}"
        put = kinesis.put_record(StreamName=stream, Data=payload.encode(), PartitionKey=key)
        assert put["ShardId"] == shard_id, f"record {i} went to {put['ShardId']!r}, not {shard_id!r}"
        written.append((put["SequenceNumber"], payload, key))

    role = ctx.unique_name("sim2real-xsvc-rdrole-")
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
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG["sim2real"]}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    read_grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["kinesis:GetShardIterator", "kinesis:GetRecords"],
                "Resource": stream_arn,
            }
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read", PolicyDocument=json.dumps(read_grant))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read"), "NoSuchEntity")
    )

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-rdapi-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAG,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    streams_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="streams")["id"]
    named_id = ag.create_resource(
        restApiId=api_id, parentId=streams_id, pathPart="{stream-name}"
    )["id"]
    iterator_id = ag.create_resource(
        restApiId=api_id, parentId=named_id, pathPart="sharditerator"
    )["id"]
    records_id = ag.create_resource(restApiId=api_id, parentId=named_id, pathPart="records")["id"]
    _kinesis_get_method(
        ctx, ag, api_id, iterator_id, "GetShardIterator", _ITERATOR_TEMPLATE, role_arn
    )
    _kinesis_get_method(ctx, ag, api_id, records_id, "GetRecords", _RECORDS_TEMPLATE, role_arn)
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = f"{ctx.api_url(api_id, _STAGE)}/streams/{stream}"

    iterator = _get_json_until(
        ctx,
        f"{base}/sharditerator",
        "ShardIterator",
        "GET sharditerator never returned a shard iterator",
        params={"shard-id": shard_id},
    )["ShardIterator"]

    # Limit 2 under three records forces the read across at least two GetRecords pages, so
    # the NextShardIterator the stage returns must itself be usable through the header.
    read = []
    page_sizes = []
    deadline = time.monotonic() + _bounded(ctx, 90.0)
    while True:
        page = _get_json_until(
            ctx,
            f"{base}/records",
            "Records",
            "GET records never returned a GetRecords page",
            headers={"Shard-Iterator": iterator},
        )
        page_sizes.append(len(page["Records"]))
        read.extend(page["Records"])
        if len(read) >= len(written):
            break
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"only {len(read)} of {len(written)} records came back through the stage "
                f"in pages of {page_sizes!r}"
            )
        iterator = page["NextShardIterator"]
        if not page["Records"]:
            time.sleep(1)

    got = [
        (r["SequenceNumber"], base64.b64decode(r["Data"]).decode(), r["PartitionKey"])
        for r in read
    ]
    assert got == written, (
        f"the stage returned records {got!r}; the stream was written {written!r} in this order"
    )
    assert max(page_sizes) <= 2, f"GetRecords at Limit 2 returned pages of {page_sizes!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
