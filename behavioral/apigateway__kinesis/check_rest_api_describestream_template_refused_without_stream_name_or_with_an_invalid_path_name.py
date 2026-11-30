"""rest-api-describestream-template-refused-without-stream-name-or-with-an-invalid-path-name."""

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

CHECK = "rest-api-describestream-template-refused-without-stream-name-or-with-an-invalid-path-name"
GROUP = "aws-service-integration"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "proxy"
_SELF_TAG = {"sim2real": "rest-api-kinesis-describe-refusals"}
_JSON_11 = "'application/x-amz-json-1.1'"
_NAME_TEMPLATE = '{"StreamName": "$input.params(\'stream-name\')"}'
_BAD_NAME = "bad!stream"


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


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """Kinesis refuses a DescribeStream integration whose template names no stream, and one whose
    path names an invalid stream, naming that value; the path-mapped template describes a real one.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    apig = ctx.client("apigateway")
    iam = ctx.client("iam")

    stream = _new_stream(ctx, kinesis, "sim2real-xsvc-dsr-")
    role_arn = _proxy_role(ctx, iam)
    api_id, root = _new_api(ctx, apig)
    streams_id = apig.create_resource(restApiId=api_id, parentId=root, pathPart="streams")["id"]
    _describe_method(
        apig, api_id, streams_id, "{stream-name}",
        role_arn=role_arn, region=ctx.region, template=_NAME_TEMPLATE, content_type=_JSON_11,
    )
    _describe_method(
        apig, api_id, root, "unnamed",
        role_arn=role_arn, region=ctx.region, template="{}", content_type=_JSON_11,
    )
    apig.create_deployment(restApiId=api_id, stageName=_STAGE)
    _active(kinesis, stream)
    base = ctx.api_url(api_id, _STAGE)

    # Positive control: the path-mapped template describes the check's own stream.
    described = json.loads(_first_success(ctx, f"{base}/streams/{stream}"))["StreamDescription"]
    assert (described["StreamName"], described["StreamStatus"]) == (stream, "ACTIVE"), (
        f"the control described {described['StreamName']!r} in {described['StreamStatus']!r}"
    )

    # A path value outside the stream-name pattern reaches Kinesis verbatim and is refused.
    status, text = _signed_get(ctx, f"{base}/streams/{_BAD_NAME}")
    assert status == 400, f"an invalid path name answered {status} {text[:200]!r}, expected 400"
    refusal = json.loads(text)
    got = (refusal.get("__type"), refusal.get("message"))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{_BAD_NAME}' at 'streamName' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_.-]+",
    )
    assert got == want, f"an invalid path name was refused with {got!r}, expected {want!r}"

    # The same action with a template that maps no StreamName and no StreamARN.
    status, text = _signed_get(ctx, f"{base}/unnamed")
    assert status == 400, f"a template naming no stream answered {status} {text[:200]!r}, expected 400"
    refusal = json.loads(text)
    got = (refusal.get("__type"), refusal.get("message"))
    want = (
        "InvalidArgumentException",
        "Stream arn and stream name can't be empty at the same time",
    )
    assert got == want, f"a template naming no stream was refused with {got!r}, expected {want!r}"

    # Neither refusal touched the stream: an independent read still finds it ACTIVE.
    held = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    assert held["StreamStatus"] == "ACTIVE", f"after the refusals the stream is {held['StreamStatus']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
