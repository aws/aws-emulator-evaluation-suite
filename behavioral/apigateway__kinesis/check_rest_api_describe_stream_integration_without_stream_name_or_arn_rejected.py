"""rest-api-describe-stream-integration-without-stream-name-or-arn-rejected."""

from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-describe-stream-integration-without-stream-name-or-arn-rejected"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_PROPAGATING = ("AccessDeniedException", "UnrecognizedClientException")

_EMPTY_IDENTITY = {
    "__type": "InvalidArgumentException",
    "message": "Stream arn and stream name can't be empty at the same time",
}


def _gone_ok(undo, *missing: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_it


def _signed_once(ctx, verb: str, url: str) -> tuple[int, str]:
    """One SigV4-signed execute-api request; returns (status, body text)."""
    frozen = ctx.client("apigateway")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method=verb, url=url, headers={"Content-Type": "application/json"})
    SigV4Auth(frozen, "execute-api", ctx.region).add_auth(req)
    resp = requests.request(
        verb, url, headers=dict(req.headers), verify=ctx.http_verify, timeout=30
    )
    return resp.status_code, resp.text


def _signed(ctx, verb: str, url: str) -> tuple[int, str]:
    """_signed_once, repeated while the fresh credentials role is not yet usable end to end."""
    answer = (0, "")
    for attempt in range(8):
        answer = _signed_once(ctx, verb, url)
        # API Gateway answers 500 while it cannot assume the role; Kinesis may still reject
        # the role's new session or grant for a short while after it is created.
        if answer[0] != 500 and not any(m in answer[1] for m in _PROPAGATING):
            return answer
        time.sleep(min(2 * (attempt + 1), 10))
    return answer


def _until_served(ctx, verb: str, url: str) -> tuple[int, str]:
    """First call through a fresh stage and role: retry while the stage or role propagates."""
    answer = (0, "")
    for attempt in range(8):
        answer = _signed(ctx, verb, url)
        if answer[0] == 200:
            return answer
        time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError(f"{verb} {url.rsplit('/', 2)[-2]}/... never answered 200: {answer!r}")


def _wire(ag, api_id, parent, part, verb, action, template, region, role_arn) -> str:
    """Add ``/part/{stream-name}`` with ``verb`` proxied to the Kinesis ``action``."""
    holder = ag.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    leaf = ag.create_resource(restApiId=api_id, parentId=holder, pathPart="{stream-name}")["id"]
    ag.put_method(restApiId=api_id, resourceId=leaf, httpMethod=verb, authorizationType="AWS_IAM")
    ag.put_integration(
        restApiId=api_id,
        resourceId=leaf,
        httpMethod=verb,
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
    # Kinesis answers a refused call with a 4xx; map it to 400 so the client sees the refusal.
    for status, pattern in (("200", ""), ("400", "4\\d{2}")):
        ag.put_method_response(
            restApiId=api_id, resourceId=leaf, httpMethod=verb, statusCode=status
        )
        ag.put_integration_response(
            restApiId=api_id,
            resourceId=leaf,
            httpMethod=verb,
            statusCode=status,
            selectionPattern=pattern,
        )
    return leaf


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
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A REST API proxying GET to Kinesis DescribeStream describes the stream when its mapping sends
    StreamName or StreamARN, and Kinesis refuses the same proxy when the mapping sends neither.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_DescribeStream.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")

    stream = ctx.unique_name("sim2real-xsvc-descproxy-")
    kinesis.create_stream(StreamName=stream, ShardCount=1)
    ctx.on_cleanup(
        _gone_ok(
            lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    summary = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    stream_arn = summary["StreamARN"]
    arn_shape = rf"arn:aws:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(stream)}"
    assert re.fullmatch(arn_shape, stream_arn), (
        "DescribeStreamSummary's StreamARN is not this account's and Region's ARN for the stream"
    )
    shard_ids = _shard_ids(kinesis, stream)
    assert len(shard_ids) == 1, f"a one-shard stream lists {len(shard_ids)} shards"
    assert re.fullmatch(r"shardId-\d{12}", shard_ids[0]), (
        f"ListShards returned shard id {shard_ids[0]!r}, not shardId- and 12 digits"
    )

    role_name = ctx.unique_name("sim2real-xsvc-descproxy-")
    role_arn = iam.create_role(
        RoleName=role_name,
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
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="describe-own-stream",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "kinesis:DescribeStream", "Resource": stream_arn}
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _gone_ok(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="describe-own-stream"),
            "NoSuchEntity",
        )
    )

    api_id = ag.create_rest_api(
        name=stream, endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(_gone_ok(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    by_name = "{\"StreamName\": \"$input.params('stream-name')\"}"
    by_arn = (
        f'{{"StreamARN": "arn:aws:kinesis:{ctx.region}:{ctx.account}:stream/'
        "$input.params('stream-name')\"}"
    )
    for part, template in (("streams", by_name), ("arns", by_arn), ("bare", "{}")):
        _wire(ag, api_id, root, part, "GET", "DescribeStream", template, ctx.region, role_arn)
    ag.create_deployment(restApiId=api_id, stageName="live")
    base = ctx.api_url(api_id, "live")

    # The positive control: the documented mapping describes exactly the stream named in the path.
    _, text = _until_served(ctx, "GET", f"{base}/streams/{stream}")
    described = json.loads(text)["StreamDescription"]
    assert described["StreamName"] == stream, (
        f"described stream name {described['StreamName']!r}, expected the path's name"
    )
    assert described["StreamARN"] == stream_arn, "described ARN differs from DescribeStreamSummary"
    assert [s["ShardId"] for s in described["Shards"]] == shard_ids, (
        f"described shards {[s['ShardId'] for s in described['Shards']]!r} != {shard_ids!r}"
    )

    # StreamARN stands in for StreamName: the ARN-only mapping describes the same stream.
    status, text = _until_served(ctx, "GET", f"{base}/arns/{stream}")
    by_arn_desc = json.loads(text)["StreamDescription"]
    assert (by_arn_desc["StreamName"], by_arn_desc["StreamARN"]) == (stream, stream_arn), (
        f"the ARN-only mapping described {by_arn_desc['StreamName']!r}, expected the path's stream"
    )

    # The one broken thing: a mapping that sends neither identifier is refused by Kinesis.
    status, text = _signed(ctx, "GET", f"{base}/bare/{stream}")
    assert status == 400, f"the mapping with no stream identifier answered {status}: {text[:200]!r}"
    assert json.loads(text) == _EMPTY_IDENTITY, f"refusal body was {text[:300]!r}"

    # The identical call through the documented mapping still answers after the refusal.
    status, text = _signed(ctx, "GET", f"{base}/streams/{stream}")
    assert status == 200, f"the documented mapping answered {status} after the refusal"
    assert json.loads(text)["StreamDescription"]["StreamName"] == stream, (
        f"the documented mapping described another stream after the refusal: {text[:200]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
