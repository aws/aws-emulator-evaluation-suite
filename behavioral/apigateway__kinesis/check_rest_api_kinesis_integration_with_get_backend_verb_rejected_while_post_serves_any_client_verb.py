"""rest-api-kinesis-integration-with-get-backend-verb-rejected-while-post-serves-any-client-verb."""

from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-kinesis-integration-with-get-backend-verb-rejected-while-post-serves-any-client-verb"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_PROPAGATING = ("AccessDeniedException", "UnrecognizedClientException")

_SUMMARY_TEMPLATE = "{\"StreamName\": \"$input.params('stream-name')\"}"


def _tolerating(undo, *missing: str):
    """Teardown raising on anything but the resource's own not-found codes."""

    def fire() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return fire


def _hit_once(ctx, verb: str, url: str) -> tuple[int, str]:
    """Send one ``verb`` to an execute-api URL with SigV4 auth; return status and body."""
    frozen = ctx.client("apigateway")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method=verb, url=url, headers={"Accept": "application/json"})
    SigV4Auth(frozen, "execute-api", ctx.region).add_auth(req)
    r = requests.request(verb, url, headers=dict(req.headers), verify=ctx.http_verify, timeout=30)
    return r.status_code, r.text


def _hit(ctx, verb: str, url: str) -> tuple[int, str]:
    """_hit_once, repeated while the fresh credentials role is not yet usable end to end."""
    answer = (0, "")
    for attempt in range(8):
        answer = _hit_once(ctx, verb, url)
        # API Gateway answers 500 while it cannot assume the role; Kinesis may still reject
        # the role's new session or grant for a short while after it is created.
        if answer[0] != 500 and not any(m in answer[1] for m in _PROPAGATING):
            return answer
        time.sleep(min(2 * (attempt + 1), 10))
    return answer


def _summary_route(ag, api_id, parent, part, client_verb, backend_verb, region, role_arn):
    """``client_verb /part/{stream-name}`` proxied to DescribeStreamSummary over ``backend_verb``."""
    top = ag.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    leaf = ag.create_resource(restApiId=api_id, parentId=top, pathPart="{stream-name}")["id"]
    ag.put_method(
        restApiId=api_id, resourceId=leaf, httpMethod=client_verb, authorizationType="AWS_IAM"
    )
    ag.put_integration(
        restApiId=api_id,
        resourceId=leaf,
        httpMethod=client_verb,
        type="AWS",
        integrationHttpMethod=backend_verb,
        uri=f"arn:aws:apigateway:{region}:kinesis:action/DescribeStreamSummary",
        credentials=role_arn,
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-amz-json-1.1'"
        },
        requestTemplates={"application/json": _SUMMARY_TEMPLATE},
        passthroughBehavior="NEVER",
    )
    for code, pattern in (("200", ""), ("400", "4\\d{2}")):
        ag.put_method_response(
            restApiId=api_id, resourceId=leaf, httpMethod=client_verb, statusCode=code
        )
        ag.put_integration_response(
            restApiId=api_id,
            resourceId=leaf,
            httpMethod=client_verb,
            statusCode=code,
            selectionPattern=pattern,
        )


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
    """Kinesis serves an API Gateway AWS integration only over a POST backend request: GET and
    DELETE client methods both get the summary through POST, and a GET backend is refused.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")

    stream = ctx.unique_name("sim2real-xsvc-verbproxy-")
    kinesis.create_stream(StreamName=stream, ShardCount=1)
    ctx.on_cleanup(
        _tolerating(
            lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    own = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    assert re.fullmatch(
        rf"arn:aws:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(stream)}",
        own["StreamARN"],
    ), "DescribeStreamSummary's StreamARN is not this account's and Region's ARN for the stream"

    role = ctx.unique_name("sim2real-xsvc-verbproxy-")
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
        Tags=[{"Key": "sim2real", "Value": "verb-proxy"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_tolerating(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="summarise-own-stream",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "kinesis:DescribeStreamSummary",
                        "Resource": own["StreamARN"],
                    }
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _tolerating(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="summarise-own-stream"),
            "NoSuchEntity",
        )
    )

    api_id = ag.create_rest_api(
        name=stream, endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": "verb"}
    )["id"]
    ctx.on_cleanup(_tolerating(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    for part, client_verb, backend_verb in (
        ("read", "GET", "POST"),
        ("drop", "DELETE", "POST"),
        ("getback", "GET", "GET"),
    ):
        _summary_route(ag, api_id, root, part, client_verb, backend_verb, ctx.region, role_arn)
    ag.create_deployment(restApiId=api_id, stageName="live")
    base = ctx.api_url(api_id, "live")

    # The control: a GET client method over a POST backend returns the stream's own summary.
    got = (0, "")
    for attempt in range(8):
        got = _hit(ctx, "GET", f"{base}/read/{stream}")
        if got[0] == 200:
            break
        time.sleep(min(2 * (attempt + 1), 10))
    assert got[0] == 200, f"GET over a POST backend never answered 200: {got!r}"
    via_get = json.loads(got[1])["StreamDescriptionSummary"]
    assert (via_get["StreamName"], via_get["StreamARN"], via_get["OpenShardCount"]) == (
        stream,
        own["StreamARN"],
        1,
    ), f"GET over POST summarised {via_get.get('StreamName')!r} with {via_get.get('OpenShardCount')!r} shards"

    # A DELETE client method is only a read here: the backend verb and action decide what runs.
    status, text = _hit(ctx, "DELETE", f"{base}/drop/{stream}")
    assert status == 200, f"DELETE over a POST backend answered {status}: {text[:300]!r}"
    assert json.loads(text)["StreamDescriptionSummary"]["StreamARN"] == own["StreamARN"], (
        f"DELETE over POST summarised another stream: {text[:200]!r}"
    )

    # The one broken thing: the same action and mapping over a GET backend request.
    status, text = _hit(ctx, "GET", f"{base}/getback/{stream}")
    assert (status, text) == (400, "<UnknownOperationException/>\n"), (
        f"a GET backend request answered {status} {text[:300]!r}"
    )

    # Neither the DELETE client method nor the refused GET backend changed the stream.
    after = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    changed = sorted(k for k in set(own) | set(after) if own.get(k) != after.get(k))
    assert not changed, f"the stream summary changed after the proxied calls in {changed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
