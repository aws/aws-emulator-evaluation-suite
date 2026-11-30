"""shard-iterator-proxy-get-method-returns-iterator-reading-from-trim-horizon."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "shard-iterator-proxy-get-method-returns-iterator-reading-from-trim-horizon"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "iter"
_TAGS = {"purpose": "apigateway-kinesis"}
_ITERATOR_TEMPLATE = """{
  "ShardId": "$input.params('shard-id')",
  "ShardIteratorType": "TRIM_HORIZON",
  "StreamName": "$input.params('stream-name')"
}"""


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A GET /streams/{stream-name}/sharditerator method sent to GetShardIterator as a POST returns an
    iterator that GetRecords reads from the shard's trim horizon: every record already put, in order.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")

    stream = ctx.unique_name("apigw-kinesis-iter-")
    kinesis.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags=_TAGS
    )
    ctx.on_cleanup(_teardown(lambda: kinesis.delete_stream(StreamName=stream), "ResourceNotFoundException"))
    stream_arn, shard = _await_active(ctx, kinesis, stream)

    written = []
    previous = None
    for n in range(3):
        extra = {"SequenceNumberForOrdering": previous} if previous else {}
        data = f"entry {n} {ctx.unique_name('i-')}".encode()
        previous = kinesis.put_record(StreamName=stream, Data=data, PartitionKey="ordered", **extra)["SequenceNumber"]
        written.append((previous, data))

    role_arn = _proxy_role(ctx, iam, "kinesis:GetShardIterator", [stream_arn])
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("apigw-kinesis-iter-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAGS,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    streams_res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="streams")["id"]
    named_res = apigw.create_resource(restApiId=api_id, parentId=streams_res, pathPart="{stream-name}")["id"]
    iter_res = apigw.create_resource(restApiId=api_id, parentId=named_res, pathPart="sharditerator")["id"]
    apigw.put_method(
        restApiId=api_id,
        resourceId=iter_res,
        httpMethod="GET",
        authorizationType="AWS_IAM",
        requestParameters={"method.request.path.stream-name": True, "method.request.querystring.shard-id": False},
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=iter_res,
        httpMethod="GET",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/GetShardIterator",
        credentials=role_arn,
        requestParameters={"integration.request.header.Content-Type": "'application/x-amz-json-1.1'"},
        requestTemplates={"application/json": _ITERATOR_TEMPLATE},
        passthroughBehavior="WHEN_NO_TEMPLATES",
    )
    apigw.put_method_response(restApiId=api_id, resourceId=iter_res, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=iter_res, httpMethod="GET", statusCode="200")
    stored = apigw.get_integration(restApiId=api_id, resourceId=iter_res, httpMethod="GET")
    assert stored.get("httpMethod") == "POST", (
        f"the GET method's integration should call Kinesis with POST, stored {stored.get('httpMethod')!r}"
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    query = urllib.parse.urlencode({"shard-id": shard})
    url = f"{ctx.api_url(api_id, _STAGE)}/streams/{stream}/sharditerator?{query}"
    status, _, body = _call_until_authorized(ctx, "GET", url)
    assert status == 200, f"GET /sharditerator answered {status}: {body[:300]!r}"
    answer = json.loads(body)
    assert list(answer) == ["ShardIterator"] and answer["ShardIterator"], (
        f"GET /sharditerator should return only a ShardIterator, got keys {sorted(answer)!r}"
    )

    read = _drain(ctx, kinesis, answer["ShardIterator"], len(written))
    assert [r["SequenceNumber"] for r in read] == [seq for seq, _ in written], (
        f"the proxied iterator should read the {len(written)} records from the trim horizon in order, "
        f"read {len(read)}"
    )
    assert [r["Data"] for r in read] == [data for _, data in written], (
        f"records read through the proxied iterator carry {[r['Data'] for r in read]!r}"
    )


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await_active(ctx, kinesis, stream):
    """(ARN, shard id) once the stream is ACTIVE and ListShards lists its one shard."""
    deadline = time.monotonic() + min(180.0, (ctx.time_left() or 180.0) - 30.0)
    while True:
        summary = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
        shards = []
        if summary["StreamStatus"] == "ACTIVE":
            try:
                shards = kinesis.list_shards(StreamName=stream)["Shards"]
            except ClientError as exc:
                # ListShards can trail DescribeStreamSummary for a moment once the stream is ACTIVE.
                if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ResourceInUseException"):
                    raise
        if shards:
            return summary["StreamARN"], shards[0]["ShardId"]
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {summary['StreamStatus']!r} with no listed shard before the deadline")
        time.sleep(2)


def _drain(ctx, kinesis, iterator, count):
    """Follows ``iterator`` until ``count`` records are read and the shard reports nothing behind."""
    deadline = time.monotonic() + min(40.0, (ctx.time_left() or 40.0) - 20.0)
    records = []
    while True:
        page = kinesis.get_records(ShardIterator=iterator, Limit=100)
        records.extend(page["Records"])
        if len(records) >= count and page.get("MillisBehindLatest") == 0:
            return records
        if time.monotonic() > deadline:
            raise AssertionError(f"read {len(records)} of {count} records before the deadline")
        iterator = page["NextShardIterator"]
        time.sleep(1)


def _proxy_role(ctx, iam, action, resources):
    """A role API Gateway assumes, allowed ``action`` on ``resources`` only."""
    name = ctx.unique_name("apigw-kinesis-iter-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="stream-access",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": action, "Resource": resources}],
        }),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="stream-access"), "NoSuchEntity"))
    return arn


def _tls(ctx):
    if ctx.http_verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=ctx.http_verify if isinstance(ctx.http_verify, str) else None)


def _run_keys(ctx):
    """The key pair the run signs with, taken from the documented subprocess environment."""
    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "the run's subprocess environment holds no key pair to sign with"
    return Credentials(key, secret, env.get("AWS_SESSION_TOKEN"))


def _signed(ctx, method, url, body=b"", content_type="application/json"):
    """(status, headers, body) of one SigV4-signed execute-api request."""
    creds = _run_keys(ctx)
    req = AWSRequest(method=method, url=url, data=body, headers={"Content-Type": content_type})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    raw = urllib.request.Request(url, data=body or None, method=method, headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(raw, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.headers, err.read()


def _call_until_authorized(ctx, method, url, body=b"", content_type="application/json"):
    """Repeats the request, at most 10 times with backoff, while the new role and stage propagate."""
    delay = 2.0
    for _ in range(10):
        status, headers, payload = _signed(ctx, method, url, body, content_type)
        settling = (b"AccessDeniedException" in payload or b"UnrecognizedClientException" in payload)
        if not (status >= 500 or status == 403 or settling):
            break
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    return status, headers, payload


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
