"""kinesis-integration-with-caller-credentials-rejected-while-role-integration-puts."""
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

CHECK = "kinesis-integration-with-caller-credentials-rejected-while-role-integration-puts"
GROUP = "kinesis-proxy"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "probe"
_TAG = {"sim2real": "apigateway-kinesis-callercreds"}
# The documented credentials value asking API Gateway to call the backend as the method's caller.
_CALLER_PASSTHROUGH = "arn:aws:iam::*:user/*"
_PUT_TEMPLATE = (
    '{"StreamName": "%s", "Data": "$util.base64Encode($input.path(\'$.data\'))", '
    '"PartitionKey": "$input.path(\'$.pk\')"}'
)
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
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A Kinesis PutRecord integration refuses caller-passthrough credentials, keeping its role,
    and the redeployed method still writes through that role to the stream.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_PutIntegration.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    apigw = ctx.client("apigateway")

    stream = ctx.unique_name("sim2real-xsvc-credstream-")
    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags=_TAG)
    ctx.on_cleanup(
        _teardown(
            lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    stream_arn = _wait_stream_active(ctx, kinesis, stream)
    shard_id = _only_shard(ctx, kinesis, stream)

    role = ctx.unique_name("sim2real-xsvc-credrole-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_APIGW_TRUST),
        Tags=[{"Key": "sim2real", "Value": "apigateway-kinesis-callercreds"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="put-record",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="put-record"), "NoSuchEntity"
        )
    )

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-credapi-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAG,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(
        r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="record")["id"]
    apigw.put_method(
        restApiId=api_id, resourceId=res, httpMethod="POST", authorizationType="AWS_IAM"
    )

    def integrate(credentials: str):
        return apigw.put_integration(
            restApiId=api_id,
            resourceId=res,
            httpMethod="POST",
            type="AWS",
            integrationHttpMethod="POST",
            uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/PutRecord",
            credentials=credentials,
            passthroughBehavior="NEVER",
            requestTemplates={"application/json": _PUT_TEMPLATE % stream},
        )

    # Positive control: the role ARN is accepted and the deployed method writes through it.
    accepted = integrate(role_arn)
    assert accepted.get("credentials") == role_arn, (
        f"PutIntegration echoed credentials {accepted.get('credentials')!r}, expected the role ARN"
    )
    apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="POST", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=res, httpMethod="POST", statusCode="200", selectionPattern=""
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/record"
    first = ctx.unique_name("sim2real-xsvc-credone-")
    _, text = _post_until(
        ctx,
        url,
        {"data": first, "pk": "pk-1"},
        lambda s, t: s == 200 and "SequenceNumber" in _as_object(t),
        "POST /record through the role integration",
    )
    assert _as_object(text).get("ShardId") == shard_id, f"POST /record answered {text[:300]!r}"

    # The refusal: Kinesis is not among the services caller credentials can reach.
    try:
        result = integrate(_CALLER_PASSTHROUGH)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"PutIntegration accepted caller credentials for Kinesis: {result!r}")
    assert got == (
        "BadRequestException",
        "Caller provided credentials are only supported for Lambda, SNS, SQS, DynamoDB, and S3.",
    ), f"PutIntegration with caller credentials was refused as {got!r}"

    # The integration kept its role, and a fresh deployment still writes through it.
    kept = apigw.get_integration(restApiId=api_id, resourceId=res, httpMethod="POST")
    assert kept.get("credentials") == role_arn, (
        f"after the refusal the integration holds credentials {kept.get('credentials')!r}"
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    second = ctx.unique_name("sim2real-xsvc-credtwo-")
    _, text = _post_until(
        ctx,
        url,
        {"data": second, "pk": "pk-2"},
        lambda s, t: s == 200 and "SequenceNumber" in _as_object(t),
        "POST /record after redeploying the refused update",
    )
    datas = _distinct(
        _all_records(ctx, kinesis, stream, shard_id, _as_object(text)["SequenceNumber"])
    )
    assert datas == [first, second], f"the stream holds {datas!r}, expected {[first, second]!r}"


def _distinct(datas):
    """``datas`` in shard order with repeats dropped, so a retried put counts once."""
    return list(dict.fromkeys(datas))


def _all_records(ctx, kinesis, stream, shard_id, through_seq):
    """Decoded data of every record from the shard's start through ``through_seq``."""
    iterator = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    out, seqs = [], []
    deadline = time.monotonic() + _budget(ctx, 60.0)
    while True:
        page = kinesis.get_records(ShardIterator=iterator, Limit=100)
        out += [r["Data"].decode() for r in page["Records"]]
        seqs += [r["SequenceNumber"] for r in page["Records"]]
        if through_seq in seqs:
            return out
        iterator = page["NextShardIterator"]
        assert time.monotonic() < deadline, f"record {through_seq!r} never read back; saw {out!r}"
        if not page["Records"]:
            time.sleep(1)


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


def _signed_post(ctx, url: str, payload: dict):
    """(status, text) of one JSON POST signed with SigV4 for execute-api; None on no answer."""
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    data = json.dumps(payload).encode()
    signed = AWSRequest(
        method="POST", url=url, data=data, headers={"Content-Type": "application/json"}
    )
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, data=data, method="POST", headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError:
        return None, ""


def _post_until(ctx, url: str, payload: dict, accept, what: str):
    """Signed requests until ``accept(status, text)`` holds, at most 10 with backoff."""
    for attempt in range(10):
        status, text = _signed_post(ctx, url, payload)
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
