"""rest-api-get-method-describes-stream-through-post-backend-request."""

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

CHECK = "rest-api-get-method-describes-stream-through-post-backend-request"
GROUP = "integrations"
SERVICES = ["apigateway", "kinesis"]

_STAGE = "dev"
_JSON11 = "application/x-amz-json-1.1"
_DESCRIBE_TEMPLATE = '{"StreamName": "$input.params(\'stream-name\')"}'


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


def _context_for(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _signed_get(ctx, client, url):
    """One SigV4 (execute-api) GET: (status, text), status None when nothing answered."""
    creds = client._request_signer._credentials.get_frozen_credentials()
    aws_req = AWSRequest(method="GET", url=url, headers={"Accept": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(aws_req)
    req = urllib.request.Request(url, method="GET", headers=dict(aws_req.headers))
    try:
        with urllib.request.urlopen(req, timeout=20, context=_context_for(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError:
        return None, ""


def _get_described(ctx, client, url):
    """GET until the body is a stream description; at most 10 tries while the role propagates."""
    delay = 2.0
    last = (None, "")
    for _ in range(10):
        last = _signed_get(ctx, client, url)
        if last[0] == 200 and '"StreamDescription"' in last[1]:
            return json.loads(last[1])["StreamDescription"]
        left = ctx.time_left()
        if left is not None and left < delay + 30:
            break
        time.sleep(delay)
        delay = min(delay * 1.6, 15.0)
    raise AssertionError(f"GET never returned a stream description: {last[0]!r} {last[1][:300]!r}")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A GET method whose AWS integration sends POST to Kinesis DescribeStream returns the path's
    stream as Kinesis describes it, and the catch-all 200 passes a missing stream's error body on.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-kinesis.html
    """
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")
    stem = ctx.unique_name("sim2real-xsvc-kdesc-")
    stream = f"{stem}-st"
    ghost = f"{stem}-none"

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
    truth = kinesis.describe_stream(StreamName=stream)["StreamDescription"]
    arn_prefix = f"arn:aws:kinesis:{ctx.region}:{ctx.account}:stream/"
    assert truth["StreamARN"] == f"{arn_prefix}{stream}", (
        f"Kinesis must describe the stream by an ARN of the form {arn_prefix}<name>, got "
        f"one {len(truth['StreamARN'])} characters long"
    )
    shard_ids = [s["ShardId"] for s in truth["Shards"]]

    role = f"{stem}-reader"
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
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    read_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "kinesis:DescribeStream",
                "Resource": f"arn:aws:kinesis:{ctx.region}:{ctx.account}:stream/{stem}-*",
            }
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="describe", PolicyDocument=json.dumps(read_policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="describe"), "NoSuchEntity")
    )

    api = ag.create_rest_api(
        name=f"{stem}-api", endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api)["items"] if r["path"] == "/")
    coll = ag.create_resource(restApiId=api, parentId=root, pathPart="streams")["id"]
    item = ag.create_resource(restApiId=api, parentId=coll, pathPart="{stream-name}")["id"]
    ag.put_method(
        restApiId=api,
        resourceId=item,
        httpMethod="GET",
        authorizationType="AWS_IAM",
        requestParameters={"method.request.path.stream-name": True},
    )
    ag.put_integration(
        restApiId=api,
        resourceId=item,
        httpMethod="GET",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:kinesis:action/DescribeStream",
        credentials=role_arn,
        requestParameters={"integration.request.header.Content-Type": f"'{_JSON11}'"},
        requestTemplates={"application/json": _DESCRIBE_TEMPLATE},
        passthroughBehavior="WHEN_NO_TEMPLATES",
    )
    ag.put_method_response(restApiId=api, resourceId=item, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api, resourceId=item, httpMethod="GET", statusCode="200")
    ag.create_deployment(restApiId=api, stageName=_STAGE)
    base = f"{ctx.api_url(api, _STAGE)}/streams"

    described = _get_described(ctx, ag, f"{base}/{stream}")
    got = (described.get("StreamName"), described.get("StreamARN"), described.get("StreamStatus"))
    want = (stream, truth["StreamARN"], "ACTIVE")
    assert got == want, f"the GET must describe the path's stream as Kinesis does: {want!r} vs {got!r}"
    served_shards = [s["ShardId"] for s in described.get("Shards", [])]
    assert served_shards == shard_ids, (
        f"the GET must list the stream's shards {shard_ids!r}, got {served_shards!r}"
    )

    # No selection pattern: Kinesis's 400 for a missing stream reaches the client as the default 200.
    status, text = _signed_get(ctx, ag, f"{base}/{ghost}")
    body = json.loads(text) if text.startswith("{") else {}
    assert (status, body.get("__type")) == (200, "ResourceNotFoundException"), (
        f"expected Kinesis's not-found body under the default 200, got {status!r} {text[:300]!r}"
    )
    message = body.get("message") or ""
    assert message.startswith(f"Stream {ghost} under account ") and message.endswith(" not found."), (
        f"the passed-on not-found message must name stream {ghost!r}, got {message[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
