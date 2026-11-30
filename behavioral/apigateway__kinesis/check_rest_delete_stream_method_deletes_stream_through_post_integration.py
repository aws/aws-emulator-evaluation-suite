"""rest-delete-stream-method-deletes-stream-through-post-integration."""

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

CHECK = "rest-delete-stream-method-deletes-stream-through-post-integration"

GROUP = "integrations"

SERVICES = ["apigateway", "kinesis"]

_TAG = {"sim2real": "rest-delete-stream"}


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


def _own_streams(kinesis) -> set[str]:
    """Every stream name ListStreams reports, all pages."""
    names: set[str] = set()
    for page in kinesis.get_paginator("list_streams").paginate():
        names.update(page["StreamNames"])
    return names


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
    """A REST DELETE method whose AWS integration POSTs Kinesis DeleteStream deletes the stream
    named in the path: it leaves the stream list and no longer describes, while a sibling stays.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    apigw = ctx.client("apigateway")

    stream = ctx.unique_name("sim2real-xsvc-delstream-")
    role = ctx.unique_name("sim2real-xsvc-delrole-")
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
                "Statement": [{"Effect": "Allow", "Action": ["kinesis:DeleteStream", "kinesis:DescribeStreamSummary"], "Resource": stream_arn}],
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

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-delapi-"),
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
    _proxy_method(
        apigw, api_id, named_id, "DELETE", "DeleteStream", role_arn, ctx.region,
        '{"StreamName": "$input.params(\'stream-name\')"}',
    )
    _await_role(apigw, api_id, named_id, f"/streams/{stream}")
    apigw.create_deployment(restApiId=api_id, stageName="v1")

    sibling = ctx.unique_name("sim2real-xsvc-delsibling-")
    kinesis.create_stream(StreamName=sibling, ShardCount=1, Tags=_TAG)
    ctx.on_cleanup(
        _teardown(
            lambda: kinesis.delete_stream(StreamName=sibling, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    _stream_active(ctx, kinesis, sibling)
    assert {stream, sibling} <= _own_streams(kinesis), "both streams must be listed before"

    status, body = _call_deployed(ctx, "DELETE", f"{ctx.api_url(api_id, 'v1')}/streams/{stream}")
    assert status == 200, f"DELETE /streams/{{stream-name}} answered {status}: {body[:400]!r}"
    assert body == "", f"DeleteStream through the method answered a body: {body[:400]!r}"

    deadline = time.monotonic() + min(180.0, (ctx.time_left() or 300.0) - 60.0)
    while stream in (listed := _own_streams(kinesis)):
        assert time.monotonic() < deadline, f"stream {stream} was still listed after the DELETE"
        time.sleep(2.0)
    try:
        gone = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    except ClientError as exc:
        err = exc.response["Error"]
        assert err["Code"] == "ResourceNotFoundException", (
            f"describing the deleted stream raised {err['Code']!r}, not ResourceNotFoundException"
        )
        expected = f"Stream {stream} under account {ctx.account} not found."
        assert err["Message"] == expected, (
            f"describing the deleted stream said {err['Message']!r}, expected {expected!r}"
        )
    else:
        raise AssertionError(
            f"the deleted stream still describes as {gone['StreamStatus']!r} after leaving the list"
        )
    assert sibling in listed, "the sibling stream left the list too; only the named one may go"
    sibling_state = kinesis.describe_stream_summary(StreamName=sibling)
    assert sibling_state["StreamDescriptionSummary"]["StreamStatus"] == "ACTIVE", (
        "the sibling stream is no longer ACTIVE after deleting the named one"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
