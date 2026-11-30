"""rest-api-shard-iterator-helper-feeds-get-records-which-returns-the-put-records."""

from __future__ import annotations

import base64
import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-shard-iterator-helper-feeds-get-records-which-returns-the-put-records"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_PROPAGATING = ("AccessDeniedException", "UnrecognizedClientException")

_ITERATOR_TEMPLATE = (
    "{\"ShardId\": \"$input.params('shard-id')\", "
    '"ShardIteratorType": "TRIM_HORIZON", '
    "\"StreamName\": \"$input.params('stream-name')\"}"
)
_RECORDS_TEMPLATE = "{\"ShardIterator\": \"$input.params('Shard-Iterator')\", \"Limit\": 10}"


def _swallow_missing(undo, *missing: str):
    """Undo a create; raise unless the error is one of the resource's not-found codes."""

    def doit() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return doit


def _api_get_once(ctx, url: str, params=None, headers=None) -> tuple[int, str]:
    """SigV4-signed GET to an execute-api stage; returns (status, body)."""
    keys = ctx.client("apigateway")._request_signer._credentials.get_frozen_credentials()
    prepared = requests.Request("GET", url, params=params).prepare()
    req = AWSRequest(method="GET", url=prepared.url, headers=dict(headers or {}))
    SigV4Auth(keys, "execute-api", ctx.region).add_auth(req)
    resp = requests.get(prepared.url, headers=dict(req.headers), verify=ctx.http_verify,
                        timeout=30)
    return resp.status_code, resp.text


def _api_get(ctx, url: str, params=None, headers=None) -> tuple[int, str]:
    """_api_get_once, repeated while the fresh credentials role is not yet usable end to end."""
    answer = (0, "")
    for attempt in range(8):
        answer = _api_get_once(ctx, url, params, headers)
        # API Gateway answers 500 while it cannot assume the role; Kinesis may still reject
        # the role's new session or grant for a short while after it is created.
        if answer[0] != 500 and not any(m in answer[1] for m in _PROPAGATING):
            return answer
        time.sleep(min(2 * (attempt + 1), 10))
    return answer


def _proxy(ag, api_id, parent, part, action, template, region, role_arn) -> None:
    """GET ``parent/part`` proxied to the Kinesis ``action`` over POST."""
    rid = ag.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    ag.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET", authorizationType="AWS_IAM")
    ag.put_integration(
        restApiId=api_id,
        resourceId=rid,
        httpMethod="GET",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{region}:kinesis:action/{action}",
        credentials=role_arn,
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-amz-json-1.1'"
        },
        requestTemplates={"application/json": template},
        passthroughBehavior="NEVER",
    )
    for code, pattern in (("200", ""), ("400", "4\\d{2}")):
        ag.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode=code)
        ag.put_integration_response(
            restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode=code,
            selectionPattern=pattern,
        )


def _shard_ids(kinesis, name: str) -> list:
    """ListShards of a just-ACTIVE stream, retried while the listing still misses the stream."""
    for attempt in range(10):
        try:
            return [s["ShardId"] for s in kinesis.list_shards(StreamName=name)["Shards"]]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
        time.sleep(2)
    return []


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c3",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """Through a REST API proxy, the GetShardIterator helper's iterator is what GetRecords consumes:
    following it returns the records put into the shard, with their data, keys and sequence numbers.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_GetRecords.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")

    stream = ctx.unique_name("sim2real-xsvc-readproxy-")
    kinesis.create_stream(StreamName=stream, ShardCount=1)
    ctx.on_cleanup(
        _swallow_missing(
            lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"][
        "StreamARN"
    ]
    assert re.fullmatch(
        rf"arn:aws:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(stream)}",
        stream_arn,
    ), "DescribeStreamSummary's StreamARN is not this account's and Region's ARN for the stream"
    shard_id = _shard_ids(kinesis, stream)[0]
    assert re.fullmatch(r"shardId-\d{12}", shard_id), (
        f"ListShards returned shard id {shard_id!r}, not shardId- and 12 digits"
    )

    sent = {}
    for key, payload in (("pk-alpha", b"first reading 41"), ("pk-beta", b"second reading 42")):
        put = kinesis.put_record(StreamName=stream, Data=payload, PartitionKey=key)
        assert put["ShardId"] == shard_id, f"a one-shard stream put to {put['ShardId']!r}"
        assert re.fullmatch(r"\d{20,}", put["SequenceNumber"]), (
            f"PutRecord returned sequence number {put['SequenceNumber']!r}, not 20 or more digits"
        )
        sent[put["SequenceNumber"]] = (key, payload)

    role = ctx.unique_name("sim2real-xsvc-readproxy-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "apigateway.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": "read-proxy"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="read-own-stream",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["kinesis:GetShardIterator", "kinesis:GetRecords"],
                        "Resource": stream_arn,
                    }
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _swallow_missing(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-own-stream"),
            "NoSuchEntity",
        )
    )

    api_id = ag.create_rest_api(
        name=stream, endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": "read"}
    )["id"]
    ctx.on_cleanup(
        _swallow_missing(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException")
    )
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    top = ag.create_resource(restApiId=api_id, parentId=root, pathPart="streams")["id"]
    named = ag.create_resource(restApiId=api_id, parentId=top, pathPart="{stream-name}")["id"]
    _proxy(ag, api_id, named, "sharditerator", "GetShardIterator", _ITERATOR_TEMPLATE,
           ctx.region, role_arn)
    _proxy(ag, api_id, named, "records", "GetRecords", _RECORDS_TEMPLATE, ctx.region, role_arn)
    ag.create_deployment(restApiId=api_id, stageName="live")
    base = f"{ctx.api_url(api_id, 'live')}/streams/{stream}"

    answer = (0, "")
    for attempt in range(8):
        answer = _api_get(ctx, f"{base}/sharditerator", params={"shard-id": shard_id})
        if answer[0] == 200:
            break
        time.sleep(min(2 * (attempt + 1), 10))
    assert answer[0] == 200, f"the GetShardIterator proxy never answered 200: {answer!r}"
    iterator = json.loads(answer[1])["ShardIterator"]
    assert isinstance(iterator, str) and 64 <= len(iterator) <= 512, (
        f"the GetShardIterator proxy returned a {type(iterator).__name__} iterator of "
        f"{len(iterator) if isinstance(iterator, str) else 0} characters"
    )

    # Follow the iterator until both records are read or the shard is caught up with them.
    got = {}
    for _ in range(15):
        status, text = _api_get(ctx, f"{base}/records", headers={"Shard-Iterator": iterator})
        assert status == 200, f"the GetRecords proxy answered {status}: {text[:300]!r}"
        batch = json.loads(text)
        for rec in batch["Records"]:
            got[rec["SequenceNumber"]] = (rec["PartitionKey"], base64.b64decode(rec["Data"]))
        if set(got) >= set(sent):
            break
        iterator = batch["NextShardIterator"]
        time.sleep(1)
    assert got == sent, (
        f"GetRecords through the proxy returned {sorted(v[0] for v in got.values())!r}, "
        f"expected {sorted(v[0] for v in sent.values())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
