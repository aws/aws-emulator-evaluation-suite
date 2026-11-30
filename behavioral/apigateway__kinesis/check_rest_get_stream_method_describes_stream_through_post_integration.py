"""rest-get-stream-method-describes-stream-through-post-integration."""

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

CHECK = "rest-get-stream-method-describes-stream-through-post-integration"

GROUP = "integrations"

SERVICES = ["apigateway", "kinesis"]

_TAG = {"sim2real": "rest-get-stream-describe"}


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


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """``cap_s``, cut to the time left less ``reserve_s`` but never under half the time left."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _stream_active(ctx, kinesis, name: str) -> dict:
    """Poll DescribeStreamSummary until the stream reports ACTIVE."""
    cap_s = 180.0
    timeout_s = _budget_s(ctx, cap_s, 60.0)
    deadline = time.monotonic() + timeout_s
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary
        if time.monotonic() > deadline:
            if timeout_s < cap_s:
                raise TimeoutError(
                    f"stream stayed {summary['StreamStatus']!r}: "
                    "the run budget ended first; not graded"
                )
            raise AssertionError(f"stream stayed {summary['StreamStatus']!r}, never ACTIVE")
        time.sleep(2.0)


def _shard_ids(kinesis, name: str) -> list[str]:
    """ListShards, read again while a just-ACTIVE stream still answers it as not found."""
    for attempt in range(10):
        try:
            return sorted(s["ShardId"] for s in kinesis.list_shards(StreamName=name)["Shards"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
        time.sleep(2.0)
    return []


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


def _ssl_context(verify):
    if verify is False:
        unverified = ssl.create_default_context()
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        return unverified
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _invoke(ctx, method: str, url: str) -> tuple[int, str]:
    """One SigV4 execute-api request; (status, body text)."""
    signer_creds = ctx.client("sts")._request_signer._credentials
    req = AWSRequest(method=method, url=url, headers={"Accept": "application/json"})
    SigV4Auth(signer_creds, "execute-api", ctx.region).add_auth(req)
    raw = urllib.request.Request(url, method=method, headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(raw, context=_ssl_context(ctx.http_verify), timeout=30) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", "replace")


def _invoke_settled(ctx, method: str, url: str) -> tuple[int, str]:
    """Retry while the new stage is still propagating; at most 10 attempts."""
    pause = 2.0
    for attempt in range(10):
        status, body = _invoke(ctx, method, url)
        settling = status in (403, 404)
        if not settling or attempt == 9:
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
    """A REST GET method whose AWS integration POSTs Kinesis DescribeStream returns the
    stream named in the path, with the ARN and shard ids Kinesis itself reports for it.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    apigw = ctx.client("apigateway")

    stream = ctx.unique_name("sim2real-xsvc-descstream-")
    role = ctx.unique_name("sim2real-xsvc-descrole-")
    policy = "describe-own-stream"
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
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role, policy))
    partition = role_arn.split(":")[1]
    stream_arn = f"arn:{partition}:kinesis:{ctx.region}:{ctx.account}:stream/{stream}"
    iam.put_role_policy(
        RoleName=role,
        PolicyName=policy,
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "kinesis:DescribeStream", "Resource": stream_arn}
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
    summary = _stream_active(ctx, kinesis, stream)
    assert summary["StreamARN"] == stream_arn, "the stream ARN is not the documented ARN form"
    shard_ids = _shard_ids(kinesis, stream)
    assert len(shard_ids) == 1, f"a one-shard stream listed shards {shard_ids!r}"

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-descapi-"),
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
        uri=f"arn:{partition}:apigateway:{ctx.region}:kinesis:action/DescribeStream",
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
    _await_role(apigw, api_id, named_id, f"/streams/{stream}")
    apigw.create_deployment(restApiId=api_id, stageName="v1")

    integration = apigw.get_integration(restApiId=api_id, resourceId=named_id, httpMethod="GET")
    assert integration["httpMethod"] == "POST", (
        f"the GET method's integration reports backend method {integration['httpMethod']!r}"
    )

    status, body = _invoke_settled(ctx, "GET", f"{ctx.api_url(api_id, 'v1')}/streams/{stream}")
    assert status == 200, f"GET /streams/{{stream-name}} answered {status}: {body[:400]!r}"
    described = json.loads(body).get("StreamDescription")
    assert isinstance(described, dict), f"no StreamDescription in the answer: {body[:400]!r}"
    assert described["StreamName"] == stream, (
        f"the method described stream {described['StreamName']!r}, not the one in the path"
    )
    assert described["StreamARN"] == stream_arn, (
        "the described stream ARN differs from the one DescribeStreamSummary reports"
    )
    assert described["StreamStatus"] == "ACTIVE", (
        f"the described stream status was {described['StreamStatus']!r}"
    )
    served_shards = sorted(s["ShardId"] for s in described["Shards"])
    assert served_shards == shard_ids, (
        f"the method listed shards {served_shards!r}; ListShards reports {shard_ids!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
