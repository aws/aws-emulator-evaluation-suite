"""rest-api-liststreams-integration-sent-as-get-rejected-while-post-lists-the-stream."""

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

CHECK = "rest-api-liststreams-integration-sent-as-get-rejected-while-post-lists-the-stream"
GROUP = "aws-service-integration"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "proxy"
_JSON_11 = "'application/x-amz-json-1.1'"
_SELF_TAG = {"sim2real": "rest-api-liststreams-verb"}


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
    """A role API Gateway assumes, allowed only kinesis:ListStreams."""
    name = ctx.unique_name("sim2real-xsvc-lsrole-")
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
        "Statement": [{"Effect": "Allow", "Action": "kinesis:ListStreams", "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="list-streams", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="list-streams"),
            "NoSuchEntity",
        )
    )
    return arn


def _list_method(apig, api_id, parent_id, part, *, verb, role_arn, region) -> None:
    """GET /<part> integrated with Kinesis ListStreams, sent to Kinesis with ``verb``."""
    rid = apig.create_resource(restApiId=api_id, parentId=parent_id, pathPart=part)["id"]
    apig.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET", authorizationType="AWS_IAM")
    # The query string pages the listing so the check's own stream is found in any account.
    page = (
        '#set($after = $input.params(\'after\'))'
        '{"Limit": 100#if($after != ""), "ExclusiveStartStreamName": "$after"#end}'
    )
    apig.put_integration(
        restApiId=api_id,
        resourceId=rid,
        httpMethod="GET",
        type="AWS",
        integrationHttpMethod=verb,
        uri=f"arn:aws:apigateway:{region}:kinesis:action/ListStreams",
        credentials=role_arn,
        requestParameters={"integration.request.header.Content-Type": _JSON_11},
        requestTemplates={"application/json": page},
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


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """Kinesis answers a ListStreams action only over POST: an AWS integration sending it as GET
    is refused with UnknownOperationException, while its POST twin lists the caller's stream.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    apig = ctx.client("apigateway")
    iam = ctx.client("iam")

    stream = ctx.unique_name("sim2real-xsvc-ls-")
    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags=dict(_SELF_TAG))
    ctx.on_cleanup(
        _teardown(
            lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    role_arn = _proxy_role(ctx, iam)

    api_id = apig.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-lsapi-"), tags=dict(_SELF_TAG)
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apig.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(
        r["id"] for r in apig.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    _list_method(apig, api_id, root, "by-post", verb="POST", role_arn=role_arn, region=ctx.region)
    _list_method(apig, api_id, root, "by-get", verb="GET", role_arn=role_arn, region=ctx.region)
    apig.create_deployment(restApiId=api_id, stageName=_STAGE)
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    own_arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"][
        "StreamARN"
    ]
    base = ctx.api_url(api_id, _STAGE)

    # Positive control: the POST integration lists streams; page until the check's own appears.
    body = json.loads(_first_success(ctx, f"{base}/by-post"))
    names, summaries = list(body["StreamNames"]), list(body.get("StreamSummaries", []))
    for _ in range(20):
        if stream in names or not body["HasMoreStreams"]:
            break
        status, text = _signed_get(ctx, f"{base}/by-post?after={names[-1]}")
        assert status == 200, f"paging ListStreams through the stage answered {status}: {text[:200]!r}"
        body = json.loads(text)
        names += body["StreamNames"]
        summaries += body.get("StreamSummaries", [])
    assert stream in names, f"the stage's ListStreams never named the check's stream; saw {len(names)} names"
    mine = [s for s in summaries if s["StreamName"] == stream]
    assert len(mine) == 1, f"expected one summary for the check's stream, got {len(mine)}"
    assert mine[0]["StreamARN"] == own_arn, "the listed StreamARN differs from DescribeStreamSummary's"
    assert mine[0]["StreamStatus"] == "ACTIVE", f"listed status {mine[0]['StreamStatus']!r}, expected 'ACTIVE'"

    # The one change: the same action and mapping, sent to Kinesis as GET instead of POST.
    status, text = _signed_get(ctx, f"{base}/by-get")
    assert (status, text.strip()) == (400, "<UnknownOperationException/>"), (
        f"a GET ListStreams integration answered {status} {text[:200]!r}; expected 400 "
        "'<UnknownOperationException/>'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
