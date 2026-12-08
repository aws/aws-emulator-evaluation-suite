"""sharditerator-method-without-shard-id-rejected-named-shard-reads-record."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sharditerator-method-without-shard-id-rejected-named-shard-reads-record"
GROUP = "kinesis-proxy"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "probe"
_TAG = {"sim2real": "apigateway-kinesis-sharditerator"}
_APIGW_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "apigateway.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A sharditerator method mapping the shard-id query string into GetShardIterator is refused
    by Kinesis when the caller omits shard-id, and naming the shard mints an iterator that reads it.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    apigw = ctx.client("apigateway")

    stream = ctx.unique_name("sim2real-xsvc-itershard-")
    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags=_TAG)
    ctx.on_cleanup(
        _teardown(
            lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    stream_arn = _wait_stream_active(ctx, kinesis, stream)
    shard_id = _only_shard(ctx, kinesis, stream)

    role = ctx.unique_name("sim2real-xsvc-iterrole-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_APIGW_TRUST),
        Tags=[{"Key": "sim2real", "Value": "apigateway-kinesis-sharditerator"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="read-iterator",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "kinesis:GetShardIterator", "Resource": stream_arn}
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-iterator"),
            "NoSuchEntity",
        )
    )

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-iterapi-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAG,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(
        r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="sharditerator")["id"]
    apigw.put_method(
        restApiId=api_id,
        resourceId=res,
        httpMethod="GET",
        authorizationType="AWS_IAM",
        requestParameters={"method.request.querystring.shard-id": False},
    )
    template = (
        '{"ShardId": "$input.params(\'shard-id\')", "ShardIteratorType": "TRIM_HORIZON", '
        f'"StreamName": "{stream}"}}'
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=res,
        httpMethod="GET",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/GetShardIterator",
        credentials=role_arn,
        passthroughBehavior="NEVER",
        requestTemplates={"application/json": template},
    )
    for status in ("200", "400"):
        apigw.put_method_response(
            restApiId=api_id, resourceId=res, httpMethod="GET", statusCode=status
        )
    apigw.put_integration_response(
        restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200", selectionPattern=""
    )
    apigw.put_integration_response(
        restApiId=api_id,
        resourceId=res,
        httpMethod="GET",
        statusCode="400",
        selectionPattern=r"4\d{2}",
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = f"{ctx.api_url(api_id, _STAGE)}/sharditerator"

    marker = ctx.unique_name("sim2real-xsvc-iterdata-")
    put = kinesis.put_record(StreamName=stream, Data=marker.encode(), PartitionKey="pk-1")
    assert put["ShardId"] == shard_id, f"record landed on {put['ShardId']!r}, not {shard_id!r}"

    # Positive control: naming the shard yields an iterator (retried across role propagation).
    named = f"{base}?{urllib.parse.urlencode({'shard-id': shard_id})}"
    status, text = _get_until(
        ctx,
        named,
        lambda s, t: s == 200 and "ShardIterator" in _as_object(t),
        "GET sharditerator naming the shard returning an iterator",
    )
    iterator = _as_object(text)["ShardIterator"]
    assert isinstance(iterator, str) and iterator, f"empty ShardIterator in {text[:300]!r}"
    page = kinesis.get_records(ShardIterator=iterator, Limit=10)
    seen = [(r["SequenceNumber"], r["Data"].decode()) for r in page["Records"]]
    assert seen == [(put["SequenceNumber"], marker)], (
        f"the iterator from the method read {seen!r}, expected only the one put record"
    )

    # The refusal: the template renders an empty ShardId, which Kinesis rejects.
    status, text = _signed_get(ctx, base)
    body = _as_object(text)
    expected = (
        "2 validation errors detected: Value '' at 'shardId' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [a-zA-Z0-9_.-]+; "
        "Value '' at 'shardId' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1"
    )
    got = (status, body.get("__type"), body.get("message", body.get("Message")))
    assert got == (400, "ValidationException", expected), (
        f"GET sharditerator without shard-id answered {got!r}; full body {text[:400]!r}"
    )
    assert "ShardIterator" not in body, f"a refused call still carried an iterator: {text[:300]!r}"


def _teardown(undo, *gone: str):
    """A cleanup running ``undo``; only the resource's own not-found codes count as deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _budget(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 30.0))


def _wait_stream_active(ctx, kinesis, stream: str) -> str:
    """The stream's ARN once DescribeStreamSummary reports it ACTIVE."""
    deadline = time.monotonic() + _budget(ctx, 180.0)
    while True:
        summary = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary["StreamARN"]
        assert time.monotonic() < deadline, f"stream stuck in {summary['StreamStatus']!r}"
        time.sleep(2)


def _only_shard(ctx, kinesis, stream: str) -> str:
    """The id of the single shard a ShardCount=1 stream describes once it lists one."""
    deadline = time.monotonic() + _budget(ctx, 60.0)
    while True:
        shards = kinesis.describe_stream(StreamName=stream)["StreamDescription"]["Shards"]
        if shards:
            break
        assert time.monotonic() < deadline, "the ACTIVE stream described no shard"
        time.sleep(2)
    assert len(shards) == 1, f"a one-shard stream listed {len(shards)} shards"
    return shards[0]["ShardId"]


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_get(ctx, url: str):
    """(status, text) of one GET signed with SigV4 for execute-api; status None on no answer."""
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    signed = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, method="GET", headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError:
        return None, ""


def _get_until(ctx, url: str, accept, what: str):
    """Signed requests until ``accept(status, text)`` holds, at most 10 with backoff."""
    for attempt in range(10):
        status, text = _signed_get(ctx, url)
        if accept(status, text):
            return status, text
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"{what}: last answer {status} {text[:300]!r}")


def _as_object(text: str) -> dict:
    try:
        value = json.loads(text)
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
