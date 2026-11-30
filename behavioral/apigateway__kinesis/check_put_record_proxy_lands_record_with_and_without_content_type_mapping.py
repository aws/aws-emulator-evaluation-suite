"""put-record-proxy-lands-record-with-and-without-content-type-mapping."""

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

CHECK = "put-record-proxy-lands-record-with-and-without-content-type-mapping"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "ctype"
_TAGS = {"purpose": "apigateway-kinesis"}
_AMZ_JSON = "application/x-amz-json-1.1"


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Kinesis PutRecord through an API Gateway AWS integration lands the mapped record whether the
    integration maps Content-Type to 'application/x-amz-json-1.1' or leaves that header unmapped; each
    integration keeps exactly the request parameters it was given.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")

    stream = ctx.unique_name("apigw-kinesis-ctype-")
    kinesis.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags=_TAGS
    )
    ctx.on_cleanup(_teardown(lambda: kinesis.delete_stream(StreamName=stream), "ResourceNotFoundException"))
    stream_arn, shard = _await_active(ctx, kinesis, stream)
    role_arn = _proxy_role(ctx, iam, "kinesis:PutRecord", [stream_arn])

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("apigw-kinesis-ctype-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAGS,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")

    header_by_path = {"typed": f"'{_AMZ_JSON}'", "untyped": None}
    resource_by_path = {}
    for part, header in header_by_path.items():
        res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart=part)["id"]
        resource_by_path[part] = res
        apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="POST", authorizationType="AWS_IAM")
        apigw.put_integration(
            restApiId=api_id,
            resourceId=res,
            httpMethod="POST",
            type="AWS",
            integrationHttpMethod="POST",
            uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/PutRecord",
            credentials=role_arn,
            requestParameters={"integration.request.header.Content-Type": header} if header else {},
            requestTemplates={"application/json": (
                f'{{"StreamName": "{stream}", "PartitionKey": "$input.path(\'$.key\')", '
                f'"Data": "$util.base64Encode($input.path(\'$.text\'))"}}'
            )},
            passthroughBehavior="NEVER",
        )
        apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="POST", statusCode="200")
        apigw.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="POST", statusCode="200")
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    typed = apigw.get_integration(restApiId=api_id, resourceId=resource_by_path["typed"], httpMethod="POST")
    assert typed.get("requestParameters") == {"integration.request.header.Content-Type": f"'{_AMZ_JSON}'"}, (
        f"the typed integration should keep its static Content-Type mapping, got {typed.get('requestParameters')!r}"
    )
    untyped = apigw.get_integration(restApiId=api_id, resourceId=resource_by_path["untyped"], httpMethod="POST")
    assert "integration.request.header.Content-Type" not in (untyped.get("requestParameters") or {}), (
        f"the untyped integration should map no Content-Type header, got {untyped.get('requestParameters')!r}"
    )

    base = ctx.api_url(api_id, _STAGE)
    sent = {}
    for part in header_by_path:
        text = f"{part} payload {ctx.unique_name('t-')}"
        key = f"{part}-key"
        status, _, body = _call_until_authorized(
            ctx, "POST", f"{base}/{part}", json.dumps({"text": text, "key": key}).encode()
        )
        assert status == 200, f"POST /{part} answered {status}: {body[:300]!r}"
        answer = json.loads(body)
        assert set(answer) >= {"SequenceNumber", "ShardId"}, (
            f"POST /{part} should return PutRecord's SequenceNumber and ShardId, got {body[:300]!r}"
        )
        sent[answer["SequenceNumber"]] = (part, text.encode(), key)

    landed = _records_by_sequence(ctx, kinesis, stream, shard, set(sent))
    for seq, (part, data, key) in sent.items():
        record = landed[seq]
        assert record["Data"] == data, f"/{part} record carries {record['Data']!r}, expected {data!r}"
        assert record["PartitionKey"] == key, (
            f"/{part} record has partition key {record['PartitionKey']!r}, expected {key!r}"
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


def _proxy_role(ctx, iam, action, resources):
    """A role API Gateway assumes, allowed ``action`` on ``resources`` only."""
    name = ctx.unique_name("apigw-kinesis-ctype-role-")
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
