"""delete-stream-proxy-missing-stream-rejected-as-400-own-stream-deleted."""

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

CHECK = "delete-stream-proxy-missing-stream-rejected-as-400-own-stream-deleted"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "drop"
_TAGS = {"purpose": "apigateway-kinesis"}
_AMZ_JSON = "application/x-amz-json-1.1"
_CTYPE_MAP = {"method.response.header.Content-Type": "integration.response.header.Content-Type"}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A DELETE /streams/{stream-name} proxy to DeleteStream answers 400 with Kinesis's not-found body and
    Content-Type for a stream that does not exist, and 200 for the check's own stream, which is then gone.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-as-kinesis-proxy-export-swagger-with-extensions.html
    """
    kinesis = ctx.client("kinesis")
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")

    stream = ctx.unique_name("apigw-kinesis-drop-")
    absent = ctx.unique_name("apigw-kinesis-drop-none-")
    kinesis.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags=_TAGS
    )
    ctx.on_cleanup(_teardown(lambda: kinesis.delete_stream(StreamName=stream), "ResourceNotFoundException"))
    stream_arn, _ = _await_active(ctx, kinesis, stream)
    absent_arn = f"arn:aws:kinesis:{ctx.region}:{ctx.account}:stream/{absent}"
    role_arn = _proxy_role(ctx, iam, "kinesis:DeleteStream", [stream_arn, absent_arn])

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("apigw-kinesis-drop-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAGS,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    streams_res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="streams")["id"]
    named_res = apigw.create_resource(restApiId=api_id, parentId=streams_res, pathPart="{stream-name}")["id"]
    apigw.put_method(
        restApiId=api_id,
        resourceId=named_res,
        httpMethod="DELETE",
        authorizationType="AWS_IAM",
        requestParameters={"method.request.path.stream-name": True},
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=named_res,
        httpMethod="DELETE",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/DeleteStream",
        credentials=role_arn,
        requestParameters={"integration.request.header.Content-Type": f"'{_AMZ_JSON}'"},
        requestTemplates={"application/json": '{"StreamName": "$input.params(\'stream-name\')"}'},
        passthroughBehavior="WHEN_NO_MATCH",
    )
    for code, pattern in (("200", None), ("400", r"4\d{2}"), ("500", r"5\d{2}")):
        apigw.put_method_response(
            restApiId=api_id,
            resourceId=named_res,
            httpMethod="DELETE",
            statusCode=code,
            responseParameters={"method.response.header.Content-Type": False},
        )
        extra = {"selectionPattern": pattern} if pattern else {}
        apigw.put_integration_response(
            restApiId=api_id,
            resourceId=named_res,
            httpMethod="DELETE",
            statusCode=code,
            responseParameters=_CTYPE_MAP,
            **extra,
        )
    stored = apigw.get_integration(restApiId=api_id, resourceId=named_res, httpMethod="DELETE")
    patterns = {k: v.get("selectionPattern") for k, v in stored["integrationResponses"].items()}
    assert patterns == {"200": None, "400": r"4\d{2}", "500": r"5\d{2}"}, (
        f"the integration should hold the default, 4xx and 5xx mappings, got {patterns!r}"
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = f"{ctx.api_url(api_id, _STAGE)}/streams"

    # The refusal: Kinesis's 400 for a stream that does not exist selects the 4\d{2} mapping.
    status, headers, body = _call_until_authorized(ctx, "DELETE", f"{base}/{absent}")
    assert status == 400, f"DELETE of a missing stream should map to 400, got {status}: {body[:300]!r}"
    refusal = json.loads(body)
    got = (refusal.get("__type"), refusal.get("message"))
    want = ("ResourceNotFoundException", f"Stream {absent} under account {ctx.account} not found.")
    assert got == want, f"expected Kinesis's body {want!r}, got {got!r}"
    assert headers.get("Content-Type") == _AMZ_JSON, (
        f"the 400 should carry Kinesis's Content-Type {_AMZ_JSON!r}, got {headers.get('Content-Type')!r}"
    )
    still = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]["StreamStatus"]
    assert still == "ACTIVE", f"the refused DELETE must leave the check's stream ACTIVE, it is {still!r}"

    # The control: the same method on the check's own stream maps to the default 200 and deletes it.
    status, headers, body = _call_until_authorized(ctx, "DELETE", f"{base}/{stream}")
    assert status == 200, f"DELETE of the check's stream should answer 200, got {status}: {body[:300]!r}"
    assert headers.get("Content-Type") == _AMZ_JSON, (
        f"the 200 should carry Kinesis's Content-Type {_AMZ_JSON!r}, got {headers.get('Content-Type')!r}"
    )
    _await_gone(ctx, kinesis, stream)

    # Once gone, the stream answers through the proxy exactly as the never-created one did.
    status, headers, body = _call_until_authorized(ctx, "DELETE", f"{base}/{stream}")
    assert status == 400, f"a second DELETE should map to 400, got {status}: {body[:300]!r}"
    again = json.loads(body)
    got = (again.get("__type"), again.get("message"))
    want = ("ResourceNotFoundException", f"Stream {stream} under account {ctx.account} not found.")
    assert got == want, f"expected Kinesis's body {want!r}, got {got!r}"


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


def _await_gone(ctx, kinesis, stream):
    """Returns once DescribeStreamSummary answers ResourceNotFoundException for ``stream``."""
    deadline = time.monotonic() + min(180.0, (ctx.time_left() or 180.0) - 30.0)
    while True:
        try:
            status = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]["StreamStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"stream still {status!r} after the proxied DeleteStream")
        time.sleep(2)


def _proxy_role(ctx, iam, action, resources):
    """A role API Gateway assumes, allowed ``action`` on ``resources`` only."""
    name = ctx.unique_name("apigw-kinesis-drop-role-")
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
