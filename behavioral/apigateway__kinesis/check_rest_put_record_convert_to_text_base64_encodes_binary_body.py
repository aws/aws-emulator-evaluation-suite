"""rest-put-record-convert-to-text-base64-encodes-binary-body."""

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

CHECK = "rest-put-record-convert-to-text-base64-encodes-binary-body"

GROUP = "integrations"

SERVICES = ["apigateway", "kinesis"]

_TAG = {"sim2real": "rest-put-record-binary-text"}

# With CONVERT_TO_TEXT, $input.body is the base64 text of the raw request bytes.
_BINARY_TEMPLATE = (
    '{"StreamName": "$input.params(\'stream-name\')", '
    '"Data": "$input.body", '
    '"PartitionKey": "binary-body"}'
)

# Bytes that are not valid UTF-8, so only a base64 hand-off can carry them intact.
_PAYLOAD = bytes([0x00, 0xFF, 0xFE, 0x80, 0xC3, 0x28, 0x1B, 0x7F]) + bytes(range(256))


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


def _records_through(kinesis, name: str, shard: str, last_seq: str) -> list[dict]:
    """Every record on ``shard`` from TRIM_HORIZON up to and including ``last_seq``."""
    iterator = kinesis.get_shard_iterator(
        StreamName=name, ShardId=shard, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    seen: list[dict] = []
    for _ in range(15):
        page = kinesis.get_records(ShardIterator=iterator, Limit=100)
        seen.extend(page["Records"])
        if any(r["SequenceNumber"] == last_seq for r in seen):
            return seen
        iterator = page["NextShardIterator"]
        time.sleep(1.0)
    raise AssertionError(f"the acknowledged record never appeared in {len(seen)} records read")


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


def _send(ctx, method: str, url: str, data: bytes | None, content_type: str) -> tuple[int, str]:
    """One SigV4-signed execute-api request with a raw body of ``content_type``."""
    headers = {"Accept": "application/json", "Content-Type": content_type}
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


def _send_deployed(ctx, method, url, data, content_type) -> tuple[int, str]:
    """Retry only while a fresh stage still answers 403 or 404; at most 10 attempts."""
    pause = 2.0
    for attempt in range(10):
        status, body = _send(ctx, method, url, data, content_type)
        if status not in (403, 404) or attempt == 9:
            return status, body
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    return status, body


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """With contentHandling CONVERT_TO_TEXT an AWS integration base64-encodes a binary request
    body before the mapping template assigns it to PutRecord's Data, so Kinesis stores the
    exact bytes the client sent.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-payload-encodings.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    apigw = ctx.client("apigateway")

    stream = ctx.unique_name("sim2real-xsvc-binstream-")
    role = ctx.unique_name("sim2real-xsvc-binrole-")
    policy = "write-own-stream"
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
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["kinesis:PutRecord", "kinesis:DescribeStreamSummary"],
                        "Resource": stream_arn,
                    }
                ],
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
        name=ctx.unique_name("sim2real-xsvc-binapi-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        binaryMediaTypes=["application/octet-stream"],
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
    apigw.put_method(
        restApiId=api_id,
        resourceId=named_id,
        httpMethod="GET",
        authorizationType="AWS_IAM",
        requestParameters={"method.request.path.stream-name": True},
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=named_id,
        httpMethod="GET",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:{role_arn.split(':')[1]}:apigateway:{ctx.region}:kinesis:action/DescribeStreamSummary",
        credentials=role_arn,
        passthroughBehavior="WHEN_NO_TEMPLATES",
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-amz-json-1.1'"
        },
        requestTemplates={"application/json": '{"StreamName": "$input.params(\'stream-name\')"}'},
    )
    apigw.put_method_response(
        restApiId=api_id, resourceId=named_id, httpMethod="GET", statusCode="200"
    )
    apigw.put_integration_response(
        restApiId=api_id, resourceId=named_id, httpMethod="GET", statusCode="200"
    )
    record_id = apigw.create_resource(restApiId=api_id, parentId=named_id, pathPart="record")["id"]
    apigw.put_method(
        restApiId=api_id,
        resourceId=record_id,
        httpMethod="PUT",
        authorizationType="AWS_IAM",
        requestParameters={"method.request.path.stream-name": True},
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=record_id,
        httpMethod="PUT",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:{role_arn.split(':')[1]}:apigateway:{ctx.region}:kinesis:action/PutRecord",
        credentials=role_arn,
        passthroughBehavior="NEVER",
        contentHandling="CONVERT_TO_TEXT",
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-amz-json-1.1'"
        },
        requestTemplates={"application/octet-stream": _BINARY_TEMPLATE},
    )
    apigw.put_method_response(
        restApiId=api_id, resourceId=record_id, httpMethod="PUT", statusCode="200"
    )
    apigw.put_integration_response(
        restApiId=api_id, resourceId=record_id, httpMethod="PUT", statusCode="200"
    )
    handling = apigw.get_integration(restApiId=api_id, resourceId=record_id, httpMethod="PUT")
    assert handling.get("contentHandling") == "CONVERT_TO_TEXT", (
        f"the integration reports contentHandling {handling.get('contentHandling')!r}"
    )
    _await_role(apigw, api_id, named_id, f"/streams/{stream}")
    apigw.create_deployment(restApiId=api_id, stageName="v1")

    url = f"{ctx.api_url(api_id, 'v1')}/streams/{stream}/record"
    status, body = _send_deployed(ctx, "PUT", url, _PAYLOAD, "application/octet-stream")
    assert status == 200, f"PUT of a binary body answered {status}: {body[:400]!r}"
    ack = json.loads(body)
    assert ack.get("ShardId") == shard, f"PutRecord acknowledged {ack!r}"

    written = _records_through(kinesis, stream, shard, ack["SequenceNumber"])
    assert len(written) == 1, f"the shard holds {len(written)} records after one PUT"
    stored = written[0]["Data"]
    assert stored == _PAYLOAD, (
        f"Kinesis stored {len(stored)} bytes starting {stored[:16]!r}; "
        f"the client sent {len(_PAYLOAD)} bytes starting {_PAYLOAD[:16]!r}"
    )
    assert written[0]["PartitionKey"] == "binary-body", (
        f"the record's partition key is {written[0]['PartitionKey']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
