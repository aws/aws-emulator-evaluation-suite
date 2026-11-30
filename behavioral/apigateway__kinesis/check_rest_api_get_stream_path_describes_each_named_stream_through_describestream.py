"""rest-api-get-stream-path-describes-each-named-stream-through-describestream."""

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

CHECK = "rest-api-get-stream-path-describes-each-named-stream-through-describestream"
GROUP = "aws-service-integration"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "proxy"
_SELF_TAG = {"sim2real": "rest-api-kinesis-describe-path"}
_JSON_11 = "'application/x-amz-json-1.1'"
_NAME_TEMPLATE = '{"StreamName": "$input.params(\'stream-name\')"}'


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _tls(verify) -> ssl.SSLContext:
    """TLS settings for the stage call, following ``ctx.http_verify``."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_get(ctx, url: str) -> tuple[int, str]:
    """One GET to the stage, SigV4-signed for execute-api; returns (status, body)."""
    frozen = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    aws_req = AWSRequest(method="GET", url=url)
    SigV4Auth(frozen, "execute-api", ctx.region).add_auth(aws_req)
    request = urllib.request.Request(url, method="GET", headers=dict(aws_req.headers))
    try:
        with urllib.request.urlopen(request, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", "replace")


def _first_success(ctx, url: str) -> str:
    """GET until 200 while the new stage and credentials role settle; bounded, backing off."""
    delay, seen = 1.0, None
    for _ in range(10):
        seen = _signed_get(ctx, url)
        if seen[0] == 200:
            return seen[1]
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"GET {url} never answered 200; last answer {seen[0]} {seen[1][:200]!r}")


def _proxy_role(ctx, iam) -> str:
    """A role API Gateway assumes for the integration, allowed only kinesis:DescribeStream."""
    name = ctx.unique_name("sim2real-xsvc-dsrole-")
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
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _SELF_TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["kinesis:DescribeStream"], "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="describe-stream", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="describe-stream"),
            "NoSuchEntity",
        )
    )
    return arn


def _describe_method(apig, api_id, parent_id, part, *, role_arn, region, template, content_type):
    """GET /<part> integrated with Kinesis DescribeStream over POST, with the given mapping."""
    rid = apig.create_resource(restApiId=api_id, parentId=parent_id, pathPart=part)["id"]
    apig.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET", authorizationType="AWS_IAM")
    mapped = {"integration.request.header.Content-Type": content_type} if content_type else {}
    apig.put_integration(
        restApiId=api_id,
        resourceId=rid,
        httpMethod="GET",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{region}:kinesis:action/DescribeStream",
        credentials=role_arn,
        requestParameters=mapped,
        requestTemplates={"application/json": template},
        passthroughBehavior="WHEN_NO_TEMPLATES",
    )
    for status, pattern in (("200", None), ("400", "4\\d{2}")):
        apig.put_method_response(
            restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode=status
        )
        extra = {"selectionPattern": pattern} if pattern else {}
        apig.put_integration_response(
            restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode=status, **extra
        )
    return rid


def _new_api(ctx, apig) -> tuple[str, str]:
    """A REST API the check owns, and its root resource id."""
    api_id = apig.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-dsapi-"), tags=dict(_SELF_TAG)
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apig.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(
        r["id"] for r in apig.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    return api_id, root


def _new_stream(ctx, kinesis, prefix: str) -> str:
    """A one-shard stream the check owns, deleted at the end."""
    name = ctx.unique_name(prefix)
    kinesis.create_stream(StreamName=name, ShardCount=1, Tags=dict(_SELF_TAG))
    ctx.on_cleanup(
        _teardown(
            lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    return name


def _active(kinesis, name: str) -> None:
    kinesis.get_waiter("stream_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _shard_ids(kinesis, name: str) -> list[str]:
    """The stream's shard ids; ListShards may not yet find a stream that just turned ACTIVE."""
    for _ in range(15):
        try:
            return [s["ShardId"] for s in kinesis.list_shards(StreamName=name)["Shards"]]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        time.sleep(2)
    raise AssertionError("ListShards never found the ACTIVE stream within 30 s")


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """GET /streams/{stream-name}, integrated with DescribeStream over POST and a template taking
    StreamName from the path, describes whichever stream the path names, retention included.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    apig = ctx.client("apigateway")
    iam = ctx.client("iam")

    short = _new_stream(ctx, kinesis, "sim2real-xsvc-dsa-")
    longer = _new_stream(ctx, kinesis, "sim2real-xsvc-dsb-")
    role_arn = _proxy_role(ctx, iam)
    api_id, root = _new_api(ctx, apig)
    streams_id = apig.create_resource(restApiId=api_id, parentId=root, pathPart="streams")["id"]
    _describe_method(
        apig, api_id, streams_id, "{stream-name}",
        role_arn=role_arn, region=ctx.region, template=_NAME_TEMPLATE, content_type=_JSON_11,
    )
    apig.create_deployment(restApiId=api_id, stageName=_STAGE)

    _active(kinesis, short)
    _active(kinesis, longer)
    kinesis.increase_stream_retention_period(StreamName=longer, RetentionPeriodHours=48)
    _active(kinesis, longer)
    expected = {short: 24, longer: 48}
    for name, hours in expected.items():
        held = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        assert held["RetentionPeriodHours"] == hours, (
            f"DescribeStreamSummary reports retention {held['RetentionPeriodHours']!r}, expected {hours}"
        )

    base = ctx.api_url(api_id, _STAGE)
    for name, hours in expected.items():
        described = json.loads(_first_success(ctx, f"{base}/streams/{name}"))["StreamDescription"]
        assert described["StreamName"] == name, (
            f"the path named one stream and the stage described {described['StreamName']!r}"
        )
        own_arn = f"arn:aws:kinesis:{ctx.region}:{ctx.account}:stream/{name}"
        assert described["StreamARN"] == own_arn, "the described StreamARN is not the named stream's ARN"
        assert described["StreamStatus"] == "ACTIVE", f"status {described['StreamStatus']!r}, expected 'ACTIVE'"
        assert described["RetentionPeriodHours"] == hours, (
            f"the stage reported retention {described['RetentionPeriodHours']!r}, expected {hours}"
        )
        shards = _shard_ids(kinesis, name)
        assert [s["ShardId"] for s in described["Shards"]] == shards, (
            f"the stage described shards {[s['ShardId'] for s in described['Shards']]!r}, ListShards {shards!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
