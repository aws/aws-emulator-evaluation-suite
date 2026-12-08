"""buffered-proxy-to-a-streaming-function-returns-status-and-headers-without-body."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "buffered-proxy-to-a-streaming-function-returns-status-and-headers-without-body"
GROUP = "response-streaming"
SERVICES = ["apigateway", "lambda"]

# The function writes the streaming reply format, but the integration below invokes it
# through the buffered Invoke path.
_HANDLER = r"""
exports.handler = awslambda.streamifyResponse(async (event, stream) => {
  stream = awslambda.HttpResponseStream.from(stream, {
    statusCode: 207,
    headers: { "x-written-by": "stream-metadata" },
  });
  stream.write("body-that-is-not-relayed");
  stream.end();
});
"""


def _gone(undo, *missing: str):
    """Run undo(); only the resource's own not-found codes count as already deleted."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_it


def _left(ctx, cap_s: float) -> float:
    remaining = ctx.time_left()
    return cap_s if remaining is None else max(1.0, min(cap_s, remaining - 5.0))


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("index.js", source)
    return buf.getvalue()


def _drop_api(apigw, api_id: str) -> None:
    """DeleteRestApi is rate limited per account; back off a bounded number of times."""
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
            time.sleep(2 * 2**attempt)


def _function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the streaming function, retrying only while its new role is not yet assumable."""
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="nodejs22.x", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=20, MemorySize=256,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 10))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return lam.get_function_configuration(FunctionName=name)["FunctionArn"]


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_get(ctx, url: str):
    """(status, headers, body) of one SigV4-signed GET to the stage; an HTTP error is returned."""
    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    signed = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    request = urllib.request.Request(url, headers=dict(signed.headers.items()), method="GET")
    try:
        with urllib.request.urlopen(request, timeout=30, context=_tls(ctx.http_verify)) as resp:  # noqa: S310
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.headers, err.read()


def _until_status(ctx, url: str, status: int):
    """Poll the stage until it answers `status`; a fresh stage and grant answer 403 or 5xx first."""
    deadline = time.monotonic() + _left(ctx, 150.0)
    last = None
    while True:
        try:
            last = _signed_get(ctx, url)
        except OSError as exc:  # the stage host can take a moment to resolve
            last = (None, {}, repr(exc).encode())
        if last[0] == status:
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"the stage never answered {status}; last {last[0]} {last[2][:200]!r}")
        time.sleep(2)


@tags(
    "axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data",
)
def run(ctx) -> None:
    """A buffered Lambda proxy integration whose function writes the streaming reply format
    answers with the metadata's status code and headers and relays none of the streamed body.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/response-transfer-mode-lambda.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    apigw = ctx.client("apigateway")

    role = ctx.unique_name("sim2real-xsvc-buf-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-buf-")
    fn_arn = _function(ctx, lam, fn, role_arn)

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-buf-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="buffered")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="GET", authorizationType="AWS_IAM")
    apigw.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="GET", type="AWS_PROXY",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations",
    )
    lam.add_permission(
        FunctionName=fn, StatementId="stage-get-buffered", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/GET/buffered",
    )
    apigw.create_deployment(restApiId=api_id, stageName="buffered")

    status, headers, body = _until_status(ctx, f"{ctx.rest_api_url(api_id, 'buffered')}/buffered", 207)
    assert headers.get("x-written-by") == "stream-metadata", (
        f"the metadata's header must reach the client; got {headers.get('x-written-by')!r}"
    )
    assert body == b"", f"the streamed body must not be relayed by a buffered integration; got {body[:200]!r}"
    direct = lam.invoke(FunctionName=fn)["Payload"].read()
    assert b"body-that-is-not-relayed" in direct, (
        f"a direct Invoke of the same function must return the body it wrote; got {direct[:300]!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
