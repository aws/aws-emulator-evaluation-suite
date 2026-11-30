"""rest-api-delete-stream-maps-kinesis-4xx-to-method-400-and-success-to-default-200."""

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

CHECK = "rest-api-delete-stream-maps-kinesis-4xx-to-method-400-and-success-to-default-200"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "v1"
_DELETE_TEMPLATE = '{"StreamName": "$input.params(\'stream-name\')"}'
_KINESIS_JSON = "application/x-amz-json-1.1"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _call_stage(ctx, signer_client, method, url):
    """One SigV4-signed execute-api request: (status, headers, text), status None on no answer."""
    creds = signer_client._request_signer._credentials.get_frozen_credentials()
    headers = {"Content-Type": "application/json"}
    signed = AWSRequest(method=method, url=url, headers=headers)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, method=method, headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx.http_verify)) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read().decode("utf-8", "replace")
    except OSError:
        return None, {}, ""


def _call_until(ctx, signer_client, method, url, accept, what):
    """Signed calls until ``accept(status, text)``; at most 10 tries, backing off for IAM to settle."""
    pause = 2.0
    last = (None, {}, "")
    for _ in range(10):
        last = _call_stage(ctx, signer_client, method, url)
        if accept(last[0], last[2]):
            return last
        left = ctx.time_left()
        if left is not None and left < pause + 30:
            break
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    raise AssertionError(f"{what}: last answer was {last[0]!r} {last[2][:300]!r}")


def _assert_stream_not_found(code, message, name, what):
    """Kinesis's not-found refusal for ``name``: its code, and a message naming the stream."""
    assert code == "ResourceNotFoundException", f"{what}: expected ResourceNotFoundException, got {code!r}"
    text = message or ""
    assert text.startswith(f"Stream {name} under account ") and text.endswith(" not found."), (
        f"{what}: expected a not-found message naming stream {name!r}, got {text[:300]!r}"
    )


def _content_type(headers):
    return next((v for k, v in headers.items() if k.lower() == "content-type"), None)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A DELETE method integrated with Kinesis DeleteStream maps the backend's 4xx to method 400 by
    status pattern and its success to the default 200, copying Kinesis's Content-Type each time.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-as-kinesis-proxy-export-swagger-with-extensions.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")
    prefix = ctx.unique_name("sim2real-xsvc-kdel-")
    stream = f"{prefix}-live"
    missing = f"{prefix}-absent"
    marker = [{"Key": "sim2real", "Value": CHECK}]

    kinesis.create_stream(
        StreamName=stream,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(
            lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
            "ResourceNotFoundException",
        )
    )
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    role = ctx.unique_name("sim2real-xsvc-kdel-role-")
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
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=marker
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "kinesis:DeleteStream",
                "Resource": f"arn:aws:kinesis:{ctx.region}:{ctx.account}:stream/{prefix}-*",
            }
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="delete-own", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="delete-own"), "NoSuchEntity"
        )
    )

    api_id = ag.create_rest_api(
        name=f"{prefix}-api", endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    streams_id = ag.create_resource(restApiId=api_id, parentId=root, pathPart="streams")["id"]
    named_id = ag.create_resource(
        restApiId=api_id, parentId=streams_id, pathPart="{stream-name}"
    )["id"]
    ag.put_method(
        restApiId=api_id,
        resourceId=named_id,
        httpMethod="DELETE",
        authorizationType="AWS_IAM",
        requestParameters={"method.request.path.stream-name": True},
    )
    ag.put_integration(
        restApiId=api_id,
        resourceId=named_id,
        httpMethod="DELETE",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/DeleteStream",
        credentials=role_arn,
        requestParameters={"integration.request.header.Content-Type": f"'{_KINESIS_JSON}'"},
        requestTemplates={"application/json": _DELETE_TEMPLATE},
        passthroughBehavior="WHEN_NO_MATCH",
    )
    copy_type = {"method.response.header.Content-Type": "integration.response.header.Content-Type"}
    for status, pattern in (("200", None), ("400", r"4\d{2}"), ("500", r"5\d{2}")):
        ag.put_method_response(
            restApiId=api_id,
            resourceId=named_id,
            httpMethod="DELETE",
            statusCode=status,
            responseParameters={"method.response.header.Content-Type": False},
        )
        extra = {} if pattern is None else {"selectionPattern": pattern}
        ag.put_integration_response(
            restApiId=api_id,
            resourceId=named_id,
            httpMethod="DELETE",
            statusCode=status,
            responseParameters=copy_type,
            **extra,
        )
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = f"{ctx.api_url(api_id, _STAGE)}/streams"

    # Refused leg: Kinesis answers 400 for a stream that does not exist; the 4\d{2} pattern maps it.
    status, headers, text = _call_until(
        ctx,
        ag,
        "DELETE",
        f"{base}/{missing}",
        lambda s, t: s == 400 and "ResourceNotFoundException" in t,
        f"DELETE of absent stream {missing!r} never mapped to 400 ResourceNotFoundException",
    )
    body = json.loads(text)
    _assert_stream_not_found(
        body.get("__type"), body.get("message"), missing, "the 400 for an absent stream"
    )
    assert _content_type(headers) == _KINESIS_JSON, (
        f"the 400 must carry Kinesis's Content-Type {_KINESIS_JSON!r}, got {_content_type(headers)!r}"
    )
    summary = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    assert summary["StreamStatus"] == "ACTIVE", (
        f"the refused delete of another name must leave {stream!r} ACTIVE, got {summary['StreamStatus']!r}"
    )

    # Positive leg: the same method on the live stream is the default response, 200.
    status, headers, text = _call_until(
        ctx,
        ag,
        "DELETE",
        f"{base}/{stream}",
        lambda s, t: s is not None and "AccessDenied" not in t,
        f"DELETE of live stream {stream!r} never got past IAM propagation",
    )
    assert status == 200, f"a successful DeleteStream maps to the default 200, got {status}: {text[:300]!r}"
    assert _content_type(headers) == _KINESIS_JSON, (
        f"the 200 must carry Kinesis's Content-Type {_KINESIS_JSON!r}, got {_content_type(headers)!r}"
    )

    deadline = time.monotonic() + min(180.0, max(10.0, (ctx.time_left() or 180.0) - 60.0))
    gone = None
    while time.monotonic() < deadline:
        try:
            kinesis.describe_stream_summary(StreamName=stream)
        except ClientError as exc:
            gone = exc.response["Error"]
            break
        time.sleep(2)
    assert gone is not None, f"stream {stream!r} was still described after the 200 DELETE"
    _assert_stream_not_found(gone["Code"], gone["Message"], stream, "the deleted stream")

    # Deleting it again goes through the 4\d{2} branch like any other absent name.
    status, headers, text = _call_stage(ctx, ag, "DELETE", f"{base}/{stream}")
    body = json.loads(text) if text.startswith("{") else {}
    assert status == 400, f"a second DELETE must map Kinesis's not-found to 400, got {status} {text[:300]!r}"
    _assert_stream_not_found(
        body.get("__type"), body.get("message"), stream, "the second DELETE of the stream"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
