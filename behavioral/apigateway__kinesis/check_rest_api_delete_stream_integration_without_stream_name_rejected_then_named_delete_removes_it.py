"""rest-api-delete-stream-integration-without-stream-name-rejected-then-named-delete-removes-it."""

from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-delete-stream-integration-without-stream-name-rejected-then-named-delete-removes-it"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_PROPAGATING = ("AccessDeniedException", "UnrecognizedClientException")


def _ignoring(undo, *missing: str):
    """A teardown that raises unless the failure is one of the resource's not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _status(kinesis, name: str) -> str | None:
    """The stream's StreamStatus, or None once Kinesis no longer knows it."""
    try:
        return kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"][
            "StreamStatus"
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_stream(kinesis, name: str) -> None:
    """Delete the stream unless Kinesis already has it gone or deleting."""
    if _status(kinesis, name) not in (None, "DELETING"):
        kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)


def _listed(kinesis, name: str) -> bool:
    """Whether ListStreams, read page by page, still names the stream."""
    for page in kinesis.get_paginator("list_streams").paginate():
        if name in page["StreamNames"]:
            return True
    return False


def _invoke_once(ctx, verb: str, url: str) -> tuple[int, str]:
    """(status, text) of one execute-api request signed with the caller's credentials."""
    keys = ctx.client("apigateway")._request_signer._credentials.get_frozen_credentials()
    signed = AWSRequest(method=verb, url=url, headers={"Content-Type": "application/json"})
    SigV4Auth(keys, "execute-api", ctx.region).add_auth(signed)
    got = requests.request(verb, url, headers=dict(signed.headers), verify=ctx.http_verify,
                           timeout=30)
    return got.status_code, got.text


def _invoke(ctx, verb: str, url: str) -> tuple[int, str]:
    """_invoke_once, repeated while the fresh credentials role is not yet usable end to end."""
    answer = (0, "")
    for attempt in range(8):
        answer = _invoke_once(ctx, verb, url)
        # API Gateway answers 500 while it cannot assume the role; Kinesis may still reject
        # the role's new session or grant for a short while after it is created.
        if answer[0] != 500 and not any(m in answer[1] for m in _PROPAGATING):
            return answer
        time.sleep(min(2 * (attempt + 1), 10))
    return answer


def _first_refusal(ctx, verb: str, url: str) -> tuple[int, str]:
    """Retry a fresh stage until Kinesis itself answers (its 400 body carries a __type)."""
    seen = (0, "")
    for attempt in range(8):
        seen = _invoke(ctx, verb, url)
        if seen[0] == 400 and '"__type"' in seen[1] and "AccessDenied" not in seen[1]:
            return seen
        time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError(f"the fresh stage never relayed a Kinesis answer: {seen!r}")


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
    """A DELETE proxied to Kinesis DeleteStream with no StreamName in its mapping is refused and
    the stream stays ACTIVE; the mapping naming the path's stream then deletes it from Kinesis.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_DeleteStream.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")

    stream = ctx.unique_name("sim2real-xsvc-delproxy-")
    kinesis.create_stream(StreamName=stream, ShardCount=1)
    ctx.on_cleanup(lambda: _drop_stream(kinesis, stream))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"][
        "StreamARN"
    ]
    assert re.fullmatch(
        rf"arn:aws:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(stream)}",
        stream_arn,
    ), "DescribeStreamSummary's StreamARN is not this account's and Region's ARN for the stream"

    role = ctx.unique_name("sim2real-xsvc-delproxy-")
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
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignoring(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="delete-own-stream",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "kinesis:DeleteStream", "Resource": stream_arn}
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _ignoring(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="delete-own-stream"),
            "NoSuchEntity",
        )
    )

    api_id = ag.create_rest_api(
        name=stream, endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(_ignoring(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    mappings = {"streams": "{\"StreamName\": \"$input.params('stream-name')\"}", "unnamed": "{}"}
    for part, template in mappings.items():
        top = ag.create_resource(restApiId=api_id, parentId=root, pathPart=part)["id"]
        leaf = ag.create_resource(restApiId=api_id, parentId=top, pathPart="{stream-name}")["id"]
        ag.put_method(
            restApiId=api_id, resourceId=leaf, httpMethod="DELETE", authorizationType="AWS_IAM"
        )
        ag.put_integration(
            restApiId=api_id,
            resourceId=leaf,
            httpMethod="DELETE",
            type="AWS",
            integrationHttpMethod="POST",
            uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/DeleteStream",
            credentials=role_arn,
            requestParameters={
                "integration.request.header.Content-Type": "'application/x-amz-json-1.1'"
            },
            requestTemplates={"application/json": template},
            passthroughBehavior="NEVER",
        )
        for code, pattern in (("200", ""), ("400", "4\\d{2}")):
            ag.put_method_response(
                restApiId=api_id, resourceId=leaf, httpMethod="DELETE", statusCode=code
            )
            ag.put_integration_response(
                restApiId=api_id,
                resourceId=leaf,
                httpMethod="DELETE",
                statusCode=code,
                selectionPattern=pattern,
            )
    ag.create_deployment(restApiId=api_id, stageName="live")
    base = ctx.api_url(api_id, "live")

    # The one broken thing: the mapping carries no stream identifier.
    status, text = _first_refusal(ctx, "DELETE", f"{base}/unnamed/{stream}")
    assert json.loads(text) == {
        "__type": "InvalidArgumentException",
        "message": "Stream arn and stream name can't be empty at the same time",
    }, f"refusal was {status} {text[:300]!r}"
    assert _status(kinesis, stream) == "ACTIVE", "the refused DELETE changed the stream's status"

    # The documented mapping deletes the named stream, which Kinesis then stops listing.
    status, text = _invoke(ctx, "DELETE", f"{base}/streams/{stream}")
    assert status == 200, f"the named DELETE answered {status}: {text[:300]!r}"
    left = ctx.time_left()
    deadline = time.monotonic() + (240.0 if left is None else min(240.0, left - 60))
    while _listed(kinesis, stream) or _status(kinesis, stream) is not None:
        assert time.monotonic() < deadline, (
            f"the stream is still known after the named DELETE: {_status(kinesis, stream)!r}"
        )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
