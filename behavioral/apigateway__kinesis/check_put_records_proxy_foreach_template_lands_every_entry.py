"""put-records-proxy-foreach-template-lands-every-entry."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-records-proxy-foreach-template-lands-every-entry"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "batch"
_TAGS = {"purpose": "apigateway-kinesis"}

# Each element of the client's "records" array becomes one PutRecords entry.
_BATCH_TEMPLATE = """{
  "StreamName": "$input.params('stream-name')",
  "Records": [
#foreach($entry in $input.path('$.records'))
    {"Data": "$util.base64Encode($entry.data)", "PartitionKey": "$entry.partition"}#if($foreach.hasNext),#end
#end
  ]
}"""


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A PUT /streams/{stream-name}/records method integrated with action/PutRecords turns each element
    of the client's array into its own record, and every returned sequence number reads back as that
    element's data and partition key.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")

    stream = ctx.unique_name("apigw-kinesis-batch-")
    kinesis.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags=_TAGS
    )
    ctx.on_cleanup(_teardown(lambda: kinesis.delete_stream(StreamName=stream), "ResourceNotFoundException"))
    stream_arn, shard = _await_active(ctx, kinesis, stream)
    role_arn = _proxy_role(ctx, iam, "kinesis:PutRecords", [stream_arn])

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("apigw-kinesis-batch-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAGS,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    streams_res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="streams")["id"]
    named_res = apigw.create_resource(restApiId=api_id, parentId=streams_res, pathPart="{stream-name}")["id"]
    records_res = apigw.create_resource(restApiId=api_id, parentId=named_res, pathPart="records")["id"]
    apigw.put_method(
        restApiId=api_id,
        resourceId=records_res,
        httpMethod="PUT",
        authorizationType="AWS_IAM",
        requestParameters={"method.request.path.stream-name": True},
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=records_res,
        httpMethod="PUT",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/PutRecords",
        credentials=role_arn,
        requestParameters={"integration.request.header.Content-Type": "'application/x-amz-json-1.1'"},
        requestTemplates={"application/json": _BATCH_TEMPLATE},
        passthroughBehavior="NEVER",
    )
    apigw.put_method_response(restApiId=api_id, resourceId=records_res, httpMethod="PUT", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=records_res, httpMethod="PUT", statusCode="200")
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    entries = [
        {"data": f"first {ctx.unique_name('d-')}", "partition": "alpha"},
        {"data": f"second {ctx.unique_name('d-')}", "partition": "beta"},
        {"data": f"third {ctx.unique_name('d-')}", "partition": "gamma"},
    ]
    url = f"{ctx.api_url(api_id, _STAGE)}/streams/{stream}/records"
    status, _, body = _call_until_authorized(ctx, "PUT", url, json.dumps({"records": entries}).encode())
    assert status == 200, f"PUT /streams/{{stream-name}}/records answered {status}: {body[:300]!r}"
    answer = json.loads(body)
    assert answer.get("FailedRecordCount") == 0, f"expected FailedRecordCount 0, got {body[:300]!r}"
    results = answer.get("Records")
    assert isinstance(results, list) and len(results) == len(entries), (
        f"expected one result per element ({len(entries)}), got {body[:300]!r}"
    )
    shard_ids = {r.get("ShardId") for r in results}
    assert shard_ids == {shard}, f"results name shards {sorted(map(str, shard_ids))}, the stream's one shard is {shard!r}"

    # PutRecords answers in request order, so result i names element i's record.
    sequences = [r["SequenceNumber"] for r in results]
    assert len(set(sequences)) == len(entries), f"sequence numbers are not distinct: {sequences!r}"
    landed = _records_by_sequence(ctx, kinesis, stream, shard, set(sequences))
    for seq, entry in zip(sequences, entries):
        record = landed[seq]
        assert record["Data"] == entry["data"].encode(), (
            f"record for element {entry['partition']!r} carries {record['Data']!r}, expected {entry['data']!r}"
        )
        assert record["PartitionKey"] == entry["partition"], (
            f"record has partition key {record['PartitionKey']!r}, expected {entry['partition']!r}"
        )
    assert len(landed) == len(entries), f"the stream holds {len(landed)} records, expected {len(entries)}"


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


def _proxy_role(ctx, iam, action, resources):
    """A role API Gateway assumes, allowed ``action`` on ``resources`` only."""
    name = ctx.unique_name("apigw-kinesis-batch-role-")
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


def _records_by_sequence(ctx, kinesis, stream, shard, wanted):
    """Records of ``shard`` keyed by sequence number, once all of ``wanted`` are read."""
    iterator = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    deadline = time.monotonic() + min(40.0, (ctx.time_left() or 40.0) - 20.0)
    found = {}
    while True:
        page = kinesis.get_records(ShardIterator=iterator, Limit=100)
        found.update({r["SequenceNumber"]: r for r in page["Records"]})
        if wanted <= set(found):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"read {len(found)} record(s); {len(wanted - set(found))} never appeared")
        iterator = page["NextShardIterator"]
        time.sleep(1)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
