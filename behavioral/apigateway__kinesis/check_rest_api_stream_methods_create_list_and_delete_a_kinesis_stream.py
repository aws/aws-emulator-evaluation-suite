"""rest-api-stream-methods-create-list-and-delete-a-kinesis-stream."""

from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-stream-methods-create-list-and-delete-a-kinesis-stream"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_TAG_KEY = "sim2real"
_TAG_VALUE = "apigateway-kinesis-stream-methods"
_STAGE = "admin"
_JSON_11 = "'application/x-amz-json-1.1'"


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """REST methods whose AWS integrations POST CreateStream, ListStreams and DeleteStream create a
    stream Kinesis serves as mapped, list it, and delete it so Kinesis no longer finds it.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    gateway = ctx.client("apigateway")
    stream = ctx.unique_name("sim2real-xsvc-streamapi-")
    stream_arn = f"arn:aws:kinesis:{ctx.region}:{ctx.account}:stream/{stream}"
    role_arn = _gateway_role(ctx, stream_arn)

    api_id = gateway.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-streamapi-"), tags={_TAG_KEY: _TAG_VALUE}
    )["id"]
    ctx.on_cleanup(
        _unless_missing(lambda: gateway.delete_rest_api(restApiId=api_id), "NotFoundException")
    )
    streams_id = _path_resources(gateway, api_id, ["streams"])
    named_id = gateway.create_resource(
        restApiId=api_id, parentId=streams_id, pathPart="{stream-name}"
    )["id"]
    create_template = (
        '{"StreamName": "$input.params(\'stream-name\')", '
        '"ShardCount": $input.path(\'$.shards\'), '
        '"Tags": {"%s": "%s"}}' % (_TAG_KEY, _TAG_VALUE)
    )
    _kinesis_method(ctx, gateway, api_id, named_id, "POST", "CreateStream", role_arn, create_template)
    _kinesis_method(
        ctx, gateway, api_id, named_id, "DELETE", "DeleteStream", role_arn,
        '{"StreamName": "$input.params(\'stream-name\')"}',
    )
    _kinesis_method(
        ctx, gateway, api_id, streams_id, "GET", "ListStreams", role_arn,
        '{"ExclusiveStartStreamName": "$input.params(\'after\')", "Limit": 1}',
    )
    gateway.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE)

    # Registered before the create, so the stream goes even when an assertion below fails.
    ctx.on_cleanup(
        _unless_missing(
            lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    status, text = _call_until_authorized(ctx, "POST", f"{base}/streams/{stream}", {"shards": 1})
    assert status == 200, f"POST /streams/{{stream-name}} answered {status}: {text[:300]!r}"

    summary = _poll(
        ctx,
        lambda: _summary_or_none(kinesis, stream),
        lambda s: s is not None and s["StreamStatus"] == "ACTIVE",
        what="the stream the API created reaching ACTIVE",
    )
    assert summary["OpenShardCount"] == 1, f"mapped ShardCount 1, got {summary['OpenShardCount']!r}"
    assert summary["StreamModeDetails"]["StreamMode"] == "PROVISIONED", (
        f"a ShardCount stream is PROVISIONED, got {summary['StreamModeDetails']!r}"
    )
    tag_list = kinesis.list_tags_for_stream(StreamName=stream)["Tags"]
    assert {"Key": _TAG_KEY, "Value": _TAG_VALUE} in tag_list, f"mapped tag missing: {tag_list!r}"

    # Walk the stage's one-name pages from just before the stream's name; each page must match
    # what Kinesis itself lists for the same start, and the walk must reach the new stream.
    after, walked = stream[:-1], []
    for _ in range(5):
        status, text = _signed(ctx, "GET", f"{base}/streams?after={after}", None)
        assert status == 200, f"GET /streams answered {status}: {text[:300]!r}"
        listed = json.loads(text)
        assert "StreamNames" in listed, f"GET /streams carried no StreamNames: {text[:300]!r}"
        page = listed["StreamNames"]
        direct = kinesis.list_streams(ExclusiveStartStreamName=after, Limit=1)["StreamNames"]
        assert page == direct, (
            f"the stage's ListStreams page after {after!r} must match Kinesis's own, "
            f"got {page!r} vs {direct!r}"
        )
        walked += page
        if stream in page or not page:
            break
        after = page[-1]
    assert stream in walked, f"ListStreams pages after {stream[:-1]!r} never named the new stream"

    status, text = _signed(ctx, "DELETE", f"{base}/streams/{stream}", None)
    assert status == 200, f"DELETE /streams/{{stream-name}} answered {status}: {text[:300]!r}"
    _poll(
        ctx,
        lambda: _summary_or_none(kinesis, stream),
        lambda summary: summary is None,
        what="Kinesis no longer finding the deleted stream",
    )
    not_found = f"Stream {stream} under account {ctx.account} not found."
    gone = _refusal(lambda: kinesis.describe_stream_summary(StreamName=stream))
    assert gone == ("ResourceNotFoundException", not_found), (
        f"the deleted stream must be not found, got {gone!r}"
    )

    status, text = _signed(ctx, "DELETE", f"{base}/streams/{stream}", None)
    body = json.loads(text)
    assert (status, body.get("__type"), body.get("message")) == (
        400,
        "ResourceNotFoundException",
        not_found,
    ), (
        f"deleting the gone stream again must be refused 400 ResourceNotFoundException with "
        f"the not-found message, got {status}: {text[:300]!r}"
    )


def _kinesis_method(ctx, gateway, api_id, resource_id, verb, action, role_arn, template):
    """A signed-only ``verb`` method whose AWS integration POSTs the Kinesis ``action``."""
    gateway.put_method(
        restApiId=api_id, resourceId=resource_id, httpMethod=verb, authorizationType="AWS_IAM"
    )
    gateway.put_integration(
        restApiId=api_id,
        resourceId=resource_id,
        httpMethod=verb,
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/{action}",
        credentials=role_arn,
        requestParameters={"integration.request.header.Content-Type": _JSON_11},
        requestTemplates={"application/json": template},
        passthroughBehavior="WHEN_NO_TEMPLATES",
    )
    for code, pattern in (("200", ""), ("400", "4\\d{2}")):
        gateway.put_method_response(
            restApiId=api_id, resourceId=resource_id, httpMethod=verb, statusCode=code
        )
        gateway.put_integration_response(
            restApiId=api_id,
            resourceId=resource_id,
            httpMethod=verb,
            statusCode=code,
            selectionPattern=pattern,
        )


def _summary_or_none(kinesis, stream):
    """The stream's summary, or None while a just-created stream is not yet visible."""
    try:
        return kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return None


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; an unexpected success raises too."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _poll(ctx, read, done, *, what):
    """``read()`` every 2 s until ``done`` holds; raises naming the last value."""
    deadline = time.monotonic() + _wait_s(ctx, 150.0)
    while True:
        value = read()
        if done(value):
            return value
        assert time.monotonic() < deadline, f"{what}: last read {value!r}"
        time.sleep(2)


def _wait_s(ctx, want):
    left = ctx.time_left()
    return want if left is None else max(1.0, min(want, left - 15.0))


def _gateway_role(ctx, stream_arn):
    """ARN of a new role API Gateway assumes: stream create, tag and delete, plus ListStreams."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-streamapi-")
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
        Tags=[{"Key": _TAG_KEY, "Value": _TAG_VALUE}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_unless_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["kinesis:CreateStream", "kinesis:AddTagsToStream", "kinesis:DeleteStream"],
                "Resource": stream_arn,
            },
            {"Effect": "Allow", "Action": "kinesis:ListStreams", "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="stream-admin", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _unless_missing(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="stream-admin"),
            "NoSuchEntity",
        )
    )
    return arn


def _path_resources(gateway, api_id, parts):
    """Create the nested resources ``parts`` under the API root; the id of the deepest one."""
    parent = next(
        r["id"] for r in gateway.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    for part in parts:
        parent = gateway.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    return parent


def _unless_missing(undo, *gone_codes):
    """A teardown that tolerates only the resource's own not-found codes."""

    def teardown():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return teardown


def _signed(ctx, method, url, payload):
    """(status, text) of one SigV4-signed execute-api request with ``payload`` as JSON, if any."""
    data = None if payload is None else json.dumps(payload).encode()
    creds = ctx.client("kinesis")._request_signer._credentials.get_frozen_credentials()
    request = AWSRequest(
        method=method, url=url, data=data, headers={"Content-Type": "application/json"}
    )
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(request)
    response = requests.request(
        method,
        url,
        data=data, headers=dict(request.headers.items()),
        timeout=30,
        verify=ctx.http_verify,
    )
    return response.status_code, response.text


def _call_until_authorized(ctx, method, url, payload):
    """Signed calls, backing off, until the new role is usable; at most 10 attempts."""
    pause = 2.0
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    for _ in range(10):
        status, text = _signed(ctx, method, url, payload)
        if status not in (403, 500, 502, 503) and "AccessDeniedException" not in text:
            return status, text
        if time.monotonic() + pause > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    raise AssertionError(f"{method} {url} never reached Kinesis: {status}: {text[:300]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
