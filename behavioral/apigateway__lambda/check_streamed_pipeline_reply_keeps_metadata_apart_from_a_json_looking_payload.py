"""streamed-pipeline-reply-keeps-metadata-apart-from-a-json-looking-payload."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "streamed-pipeline-reply-keeps-metadata-apart-from-a-json-looking-payload"
GROUP = "response-streaming"
SERVICES = ["apigateway", "lambda"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_LOG_WRITE_POLICY = "log-write"


def _log_write_policy(ctx, role_arn: str) -> str:
    """The log writes a Lambda function makes, in the check's own account and Region."""
    partition = role_arn.split(":")[1]
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:*",
        }],
    })

# The first chunk is itself shaped like response metadata: only the delimiter Lambda inserts
# after HttpResponseStream.from() tells metadata and payload apart.
_CHUNKS = [
    '{"statusCode": 418, "headers": {"X-Decoy": "payload"}}',
    "\n",
    "line two of the payload\n",
    "line three of the payload",
]
_STATUS = 203

_STREAM_SOURCE = """
const { pipeline } = require("node:stream/promises");
const { Readable } = require("node:stream");

const CHUNKS = %s;

exports.handler = awslambda.streamifyResponse(async (event, responseStream) => {
  const out = awslambda.HttpResponseStream.from(responseStream, {
    statusCode: %d,
    headers: { "Content-Type": "text/plain", "X-Chunk-Count": String(CHUNKS.length) },
  });
  await pipeline(Readable.from(CHUNKS), out);
});
""" % (json.dumps(_CHUNKS), _STATUS)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _js_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.js", _STREAM_SOURCE)
    return buf.getvalue()


def _stream_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-pipestrm-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def remove() -> None:
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName=_LOG_WRITE_POLICY),
                  "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(remove)
    iam.put_role_policy(RoleName=name, PolicyName=_LOG_WRITE_POLICY,
                        PolicyDocument=_log_write_policy(ctx, arn))
    return arn


def _stream_function(ctx, lam, name: str, role_arn: str) -> str:
    # A just-created role is refused as not assumable until IAM has propagated it.
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="nodejs22.x", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _js_zip()}, Timeout=20, MemorySize=256,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _retire_api(ag, api_id: str) -> None:
    # DeleteRestApi is throttled per account; a bounded backoff rides it out.
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt * 2, 30))


def _fetch(ctx, url: str):
    """A SigV4-signed GET; (status, lower-cased headers, raw body bytes)."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.get(url, headers=dict(req.headers.items()), timeout=60,
                        verify=ctx.http_verify, allow_redirects=False)
    return resp.status_code, {k.lower(): v for k, v in resp.headers.items()}, resp.content


@tags("axis:happy-path", "cap:c3", "cap:c6", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A streamed reply piped through stream.pipeline() reaches the client with the metadata's
    status and headers and a body of exactly the piped chunks, even when they look like metadata.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/config-rs-write-functions.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/response-streaming-lambda-configure.html
    """
    ag = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _stream_role(ctx, iam)
    fn = ctx.unique_name("sim2real-pipestrm-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _stream_function(ctx, lam, fn, role_arn)

    api = ag.create_rest_api(
        name=ctx.unique_name("sim2real-pipestrm-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = api["id"]
    ctx.on_cleanup(lambda: _retire_api(ag, api_id))
    res_id = ag.create_resource(
        restApiId=api_id, parentId=api["rootResourceId"], pathPart="piped")["id"]
    ag.put_method(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                  authorizationType="AWS_IAM")
    ag.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", type="AWS_PROXY",
        integrationHttpMethod="POST",
        uri=(f"arn:aws:apigateway:{ctx.region}:lambda:path/2021-11-15/functions/"
             f"{fn_arn}/response-streaming-invocations"),
        responseTransferMode="STREAM",
    )
    lam.add_permission(
        FunctionName=fn, StatementId="apigateway-get-piped", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/GET/piped",
    )
    ag.create_deployment(restApiId=api_id, stageName="live")
    url = f"{ctx.rest_api_url(api_id, 'live')}/piped"

    # A fresh stage takes a moment before it routes to the integration.
    deadline = time.monotonic() + 120
    while True:
        status, headers, body = _fetch(ctx, url)
        if status == _STATUS or time.monotonic() > deadline:
            break
        time.sleep(3)

    assert status == _STATUS, (
        f"the metadata's statusCode {_STATUS} must reach the client; got {status}: {body[:300]!r}")
    assert headers.get("x-chunk-count") == str(len(_CHUNKS)), (
        f"the metadata header X-Chunk-Count arrived as {headers.get('x-chunk-count')!r}")
    assert "x-decoy" not in headers, (
        f"a payload chunk shaped like metadata was read as headers: {sorted(headers)!r}")
    assert b"\x00" not in body, (
        f"the metadata delimiter leaked into the body: {body[:300]!r}")
    assert body == "".join(_CHUNKS).encode(), (
        f"the body must be exactly the piped chunks, metadata-looking first chunk included; "
        f"got {body[:400]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
