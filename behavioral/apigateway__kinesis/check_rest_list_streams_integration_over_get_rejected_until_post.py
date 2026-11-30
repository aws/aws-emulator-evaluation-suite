"""rest-list-streams-integration-over-get-rejected-until-post."""

from __future__ import annotations

import json
import time

import requests

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-list-streams-integration-over-get-rejected-until-post"

GROUP = "integrations"

SERVICES = ["apigateway", "kinesis"]

_TAG = {"sim2real": "rest-list-streams-verb"}
_STAGE = "verb"


def _teardown(undo, *not_found):
    """Run ``undo()`` at cleanup; any code other than the resource's not-found codes raises."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remaining(ctx, want_s):
    left = ctx.time_left()
    return want_s if left is None else max(1.0, min(want_s, left - 15.0))


def _invoke(ctx, url):
    """(status, body) of a SigV4-signed GET on the stage; status None when the connection fails."""
    creds = ctx.client("apigateway")._request_signer._credentials.get_frozen_credentials()
    signed = AWSRequest(method="GET", url=url, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    try:
        resp = requests.get(url, headers=dict(signed.headers), timeout=20, verify=ctx.http_verify)
    except requests.RequestException:
        return None, ""
    return resp.status_code, resp.text


def _invoke_until(ctx, url, accept, what, want_s=120.0):
    """GET until ``accept(status, body)`` holds; a role or a redeployed stage takes a while."""
    deadline = time.monotonic() + _remaining(ctx, want_s)
    while True:
        status, body = _invoke(ctx, url)
        if accept(status, body):
            return status, body
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}; last answer {status} {body[:300]!r}")
        time.sleep(2)


def _names(body):
    try:
        parsed = json.loads(body)
    except ValueError:
        return None
    return parsed.get("StreamNames") if isinstance(parsed, dict) else None


def _backend_verb(ag, api_id, resource_id, verb):
    """Point the integration at ``verb`` and redeploy, so the stage serves the change."""
    ag.update_integration(
        restApiId=api_id,
        resourceId=resource_id,
        httpMethod="GET",
        patchOperations=[{"op": "replace", "path": "/httpMethod", "value": verb}],
    )
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A REST GET method reaches Kinesis ListStreams only through a POST integration: switched to
    a GET backend the same method gets Kinesis's 400 UnknownOperationException, and switching the
    backend back to POST lists the check's stream again.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")

    stream = ctx.unique_name("sim2real-xsvc-verb-")
    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags=_TAG)

    def drop_stream():
        kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True)
        kinesis.get_waiter("stream_not_exists").wait(
            StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 30}
        )

    ctx.on_cleanup(_teardown(drop_stream, "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    role = ctx.unique_name("sim2real-xsvc-verbrole-")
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
        Tags=[{"Key": "sim2real", "Value": _TAG["sim2real"]}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "kinesis:ListStreams", "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="list", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="list"), "NoSuchEntity")
    )

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-verbapi-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAG,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="streams")["id"]
    ag.put_method(restApiId=api_id, resourceId=res_id, httpMethod="GET", authorizationType="AWS_IAM")
    ag.put_integration(
        restApiId=api_id,
        resourceId=res_id,
        httpMethod="GET",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/ListStreams",
        credentials=role_arn,
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-amz-json-1.1'"
        },
        requestTemplates={"application/json": "{}"},
        passthroughBehavior="WHEN_NO_TEMPLATES",
    )
    # Kinesis's own 4xx answers surface as the method's 400, everything else as its 200.
    for status, pattern in (("200", ""), ("400", "4\\d{2}")):
        ag.put_method_response(restApiId=api_id, resourceId=res_id, httpMethod="GET", statusCode=status)
        ag.put_integration_response(
            restApiId=api_id,
            resourceId=res_id,
            httpMethod="GET",
            statusCode=status,
            selectionPattern=pattern,
        )
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/streams"

    def lists_stream(status, body):
        return status == 200 and stream in (_names(body) or [])

    _invoke_until(ctx, url, lists_stream, "the POST integration never listed the check's stream")

    _backend_verb(ag, api_id, res_id, "GET")
    assert ag.get_integration(restApiId=api_id, resourceId=res_id, httpMethod="GET")[
        "httpMethod"
    ] == "GET", "the integration did not take the GET backend verb"
    status, body = _invoke_until(
        ctx,
        url,
        lambda s, b: s == 400,
        "the stage kept serving a listing after its integration switched to a GET backend",
    )
    assert (status, body) == (400, "<UnknownOperationException/>\n"), (
        f"ListStreams over a GET backend answered {status} {body[:300]!r}, expected 400 "
        f"'<UnknownOperationException/>\\n'"
    )
    assert _names(body) is None, f"the refused call still carried a listing: {body[:300]!r}"

    _backend_verb(ag, api_id, res_id, "POST")
    _, body = _invoke_until(
        ctx, url, lists_stream, "restoring the POST backend never listed the check's stream again"
    )
    assert stream in _names(body), f"the restored method's listing omits the stream: {body[:300]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
