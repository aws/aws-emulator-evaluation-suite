"""rest-api-kinesis-deletestream-without-role-permission-rejected."""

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

CHECK = "rest-api-kinesis-deletestream-without-role-permission-rejected"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "admin"
_POLICY = "stream-admin"


def _gone_ok(undo, *codes):
    """A teardown calling ``undo``; only the listed not-found codes count as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _delete_api(apigw, api_id):
    """DeleteRestApi is rate limited per account, so a throttled delete backs off and retries."""
    for attempt in range(6):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 5:
                raise
            time.sleep(min(30, 4 * 2**attempt))


def _drop_role(iam, role):
    for undo in (
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY),
        lambda: iam.delete_role(RoleName=role),
    ):
        _gone_ok(undo, "NoSuchEntity")()


def _grant(actions, resource):
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resource}],
        }
    )


def _left(ctx, want_s):
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 30.0))


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_delete(ctx, url):
    """One SigV4-signed DELETE to execute-api; (status, parsed JSON or raw text)."""
    frozen = ctx.client("kinesis")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method="DELETE", url=url, headers={"Content-Type": "application/json"})
    SigV4Auth(frozen, "execute-api", ctx.region).add_auth(req)
    outgoing = urllib.request.Request(url, method="DELETE", headers=dict(req.headers))
    try:
        with urllib.request.urlopen(outgoing, timeout=20, context=_tls(ctx.http_verify)) as resp:
            status, text = resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        status, text = exc.code, exc.read().decode("utf-8", "replace")
    except OSError:
        return None, ""
    try:
        return status, json.loads(text)
    except ValueError:
        return status, text


def _delete_until(ctx, url, done, what):
    """DELETE until ``done(status, body)``; a new role or policy takes seconds to apply."""
    deadline = time.monotonic() + _left(ctx, 120.0)
    while True:
        status, body = _signed_delete(ctx, url)
        if done(status, body):
            return status, body
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: last answer {status!r} {str(body)[:400]!r}")
        time.sleep(2)


def _status(kinesis, stream):
    try:
        return kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"][
            "StreamStatus"
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A DELETE proxied to Kinesis DeleteStream is refused with AccessDeniedException while the
    credentials role lacks kinesis:DeleteStream, and the stream stays; granting it deletes it.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    apigw = ctx.client("apigateway")

    stream = ctx.unique_name("sim2real-xsvc-delproxy-")
    kinesis.create_stream(
        StreamName=stream,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _gone_ok(
            lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    stream_arn = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"][
        "StreamARN"
    ]

    role = ctx.unique_name("sim2real-xsvc-delproxy-role-")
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
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role))
    # The role may write to the stream but not delete it.
    iam.put_role_policy(
        RoleName=role, PolicyName=_POLICY, PolicyDocument=_grant(["kinesis:PutRecord"], stream_arn)
    )

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-delproxy-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _delete_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    streams = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="streams")["id"]
    named = apigw.create_resource(restApiId=api_id, parentId=streams, pathPart="{name}")["id"]
    apigw.put_method(
        restApiId=api_id,
        resourceId=named,
        httpMethod="DELETE",
        authorizationType="AWS_IAM",
        requestParameters={"method.request.path.name": True},
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=named,
        httpMethod="DELETE",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/DeleteStream",
        credentials=role_arn,
        requestParameters={
            "integration.request.header.Content-Type": "'application/x-amz-json-1.1'"
        },
        requestTemplates={"application/json": '{"StreamName": "$input.params(\'name\')"}'},
        passthroughBehavior="WHEN_NO_TEMPLATES",
    )
    apigw.put_method_response(
        restApiId=api_id, resourceId=named, httpMethod="DELETE", statusCode="200"
    )
    apigw.put_integration_response(
        restApiId=api_id, resourceId=named, httpMethod="DELETE", statusCode="200",
        selectionPattern="",
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/streams/{stream}"

    expected = (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role}/BackplaneAssumeRoleSession is not "
        f"authorized to perform: kinesis:DeleteStream on resource: {stream_arn} because no "
        f"identity-based policy allows the kinesis:DeleteStream action"
    )
    # Until the new role is assumable the gateway answers 500; Kinesis's own answer follows.
    status, denied = _delete_until(
        ctx, url, lambda s, b: isinstance(b, dict) and "__type" in b,
        "the DELETE never reached Kinesis through the credentials role",
    )
    assert (status, denied.get("__type")) == (200, "AccessDeniedException"), (
        f"expected Kinesis's AccessDeniedException passed through as 200, got {status!r} {denied!r}"
    )
    assert denied.get("Message") == expected, (
        f"expected message {expected!r}, got {denied.get('Message')!r}"
    )
    assert _status(kinesis, stream) == "ACTIVE", (
        f"a refused DeleteStream must leave the stream ACTIVE, it is {_status(kinesis, stream)!r}"
    )

    iam.put_role_policy(
        RoleName=role,
        PolicyName=_POLICY,
        PolicyDocument=_grant(["kinesis:PutRecord", "kinesis:DeleteStream"], stream_arn),
    )
    # The first DELETE the new grant admits deletes the stream; only an error body carries __type.
    status, accepted = _delete_until(
        ctx, url, lambda s, b: s == 200 and not (isinstance(b, dict) and "__type" in b),
        "the DELETE never succeeded once the role allowed kinesis:DeleteStream",
    )
    assert accepted == "", f"DeleteStream through the stage must answer an empty body, got {accepted!r}"
    deadline = time.monotonic() + _left(ctx, 180.0)
    while _status(kinesis, stream) is not None:
        assert time.monotonic() < deadline, (
            f"the stream is still {_status(kinesis, stream)!r} after the proxied DeleteStream"
        )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
