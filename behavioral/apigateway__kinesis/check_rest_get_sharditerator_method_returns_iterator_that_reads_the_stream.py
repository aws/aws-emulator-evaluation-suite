"""rest-get-sharditerator-method-returns-iterator-that-reads-the-stream."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-get-sharditerator-method-returns-iterator-that-reads-the-stream"

GROUP = "integrations"

SERVICES = ["apigateway", "kinesis"]

_TAG = {"sim2real": "rest-get-sharditerator"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_rest_api(apigw, api_id: str) -> None:
    """DeleteRestApi, backing off while the account-wide delete rate refuses it."""
    pause = 2.0
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _drop_role(iam, role: str, policy: str) -> None:
    for undo in (
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy),
        lambda: iam.delete_role(RoleName=role),
    ):
        _teardown(undo, "NoSuchEntity")()


def _stream_active(ctx, kinesis, name: str) -> dict:
    """Poll DescribeStreamSummary until the stream reports ACTIVE."""
    deadline = time.monotonic() + min(180.0, (ctx.time_left() or 300.0) - 60.0)
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary
        if time.monotonic() > deadline:
            raise AssertionError(f"stream stayed {summary['StreamStatus']!r}, never ACTIVE")
        time.sleep(2.0)


def _only_shard(kinesis, name: str) -> str:
    """The one shard id, read again while a just-ACTIVE stream still answers as not found."""
    for attempt in range(10):
        try:
            shards = kinesis.list_shards(StreamName=name)["Shards"]
            assert len(shards) == 1, f"a one-shard stream listed {len(shards)} shards"
            return shards[0]["ShardId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
        time.sleep(2.0)
    raise AssertionError("ListShards never answered")


def _await_role(apigw, api_id: str, resource_id: str, path: str) -> None:
    """Test-invoke a read-only GET until API Gateway assumes the new credentials role on
    three reads in a row; a role is assumable on some hosts before others."""
    clean = 0
    for _ in range(20):
        log = apigw.test_invoke_method(
            restApiId=api_id, resourceId=resource_id, httpMethod="GET", pathWithQueryString=path
        ).get("log", "")
        clean = 0 if "does not have permission to assume" in log else clean + 1
        if clean == 3:
            return
        time.sleep(2.0)
    raise AssertionError("API Gateway did not assume the credentials role on three reads in a row")


def _tls(verify):
    if verify is False:
        loose = ssl.create_default_context()
        loose.check_hostname = False
        loose.verify_mode = ssl.CERT_NONE
        return loose
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _call(ctx, method: str, url: str, payload: dict | None = None) -> tuple[int, str]:
    """One SigV4-signed execute-api request carrying an optional JSON body."""
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    signed = AWSRequest(method=method, url=url, data=data, headers=headers)
    SigV4Auth(ctx.client("sts")._request_signer._credentials, "execute-api", ctx.region).add_auth(
        signed
    )
    req = urllib.request.Request(url, data=data, method=method, headers=dict(signed.headers.items()))
    try:
        with urllib.request.urlopen(req, context=_tls(ctx.http_verify), timeout=30) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", "replace")


def _call_deployed(ctx, method: str, url: str, payload: dict | None = None) -> tuple[int, str]:
    """Retry only while a fresh stage still answers 403 or 404; at most 10 attempts."""
    pause = 2.0
    for attempt in range(10):
        status, body = _call(ctx, method, url, payload)
        if status not in (403, 404) or attempt == 9:
            return status, body
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    return status, body


def _proxy_method(apigw, api_id, resource_id, verb, action, role_arn, region, template,
                  query=()) -> None:
    """A ``verb`` method whose AWS integration POSTs Kinesis ``action`` with a JSON template."""
    params = {"method.request.path.stream-name": True}
    params.update({f"method.request.querystring.{q}": True for q in query})
    apigw.put_method(
        restApiId=api_id,
        resourceId=resource_id,
        httpMethod=verb,
        authorizationType="AWS_IAM",
        requestParameters=params,
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=resource_id,
        httpMethod=verb,
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:{role_arn.split(':')[1]}:apigateway:{region}:kinesis:action/{action}",
        credentials=role_arn,
        passthroughBehavior="WHEN_NO_TEMPLATES",
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-amz-json-1.1'"
        },
        requestTemplates={"application/json": template},
    )
    apigw.put_method_response(
        restApiId=api_id, resourceId=resource_id, httpMethod=verb, statusCode="200"
    )
    apigw.put_integration_response(
        restApiId=api_id, resourceId=resource_id, httpMethod=verb, statusCode="200"
    )


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A REST GET method whose AWS integration POSTs Kinesis GetShardIterator returns an
    iterator for the shard in its query string that Kinesis GetRecords reads the stream with.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    apigw = ctx.client("apigateway")

    stream = ctx.unique_name("sim2real-xsvc-iterstream-")
    role = ctx.unique_name("sim2real-xsvc-iterrole-")
    policy = "own-stream-actions"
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
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role, policy))
    stream_arn = f"arn:{role_arn.split(':')[1]}:kinesis:{ctx.region}:{ctx.account}:stream/{stream}"
    iam.put_role_policy(
        RoleName=role,
        PolicyName=policy,
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": ["kinesis:GetShardIterator", "kinesis:DescribeStreamSummary"], "Resource": stream_arn}],
            }
        ),
    )

    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags=_TAG)
    ctx.on_cleanup(
        _teardown(
            lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    _stream_active(ctx, kinesis, stream)
    shard = _only_shard(kinesis, stream)

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-iterapi-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAG,
    )["id"]
    ctx.on_cleanup(lambda: _drop_rest_api(apigw, api_id))
    root = next(
        r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    streams_id = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="streams")["id"]
    named_id = apigw.create_resource(
        restApiId=api_id, parentId=streams_id, pathPart="{stream-name}"
    )["id"]
    _proxy_method(
        apigw, api_id, named_id, "GET", "DescribeStreamSummary", role_arn, ctx.region,
        '{"StreamName": "$input.params(\'stream-name\')"}',
    )
    iter_id = apigw.create_resource(
        restApiId=api_id, parentId=named_id, pathPart="sharditerator"
    )["id"]
    _proxy_method(
        apigw, api_id, iter_id, "GET", "GetShardIterator", role_arn, ctx.region,
        '{"ShardId": "$input.params(\'shard-id\')", "ShardIteratorType": "TRIM_HORIZON", '
        '"StreamName": "$input.params(\'stream-name\')"}',
        query=("shard-id",),
    )
    _await_role(apigw, api_id, named_id, f"/streams/{stream}")
    apigw.create_deployment(restApiId=api_id, stageName="v1")

    payload = f"record-for-{stream}".encode()
    put = kinesis.put_record(StreamName=stream, Data=payload, PartitionKey="iterator-read")
    assert put["ShardId"] == shard, f"PutRecord landed on {put['ShardId']!r}, not {shard!r}"

    url = f"{ctx.api_url(api_id, 'v1')}/streams/{stream}/sharditerator?shard-id={shard}"
    status, body = _call_deployed(ctx, "GET", url)
    assert status == 200, f"GET /sharditerator answered {status}: {body[:400]!r}"
    iterator = json.loads(body).get("ShardIterator")
    assert isinstance(iterator, str) and iterator, f"no ShardIterator in the answer: {body[:400]!r}"

    seen: list[dict] = []
    for _ in range(15):
        page = kinesis.get_records(ShardIterator=iterator, Limit=100)
        seen.extend(page["Records"])
        if seen:
            break
        iterator = page["NextShardIterator"]
        time.sleep(1.0)
    assert [r["SequenceNumber"] for r in seen] == [put["SequenceNumber"]], (
        f"reading with the served iterator returned {len(seen)} record(s), "
        "expected exactly the one record put before it was issued"
    )
    assert seen[0]["Data"] == payload, f"the record read back carries {seen[0]['Data']!r}"
    assert seen[0]["PartitionKey"] == "iterator-read", (
        f"the record read back has partition key {seen[0]['PartitionKey']!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
