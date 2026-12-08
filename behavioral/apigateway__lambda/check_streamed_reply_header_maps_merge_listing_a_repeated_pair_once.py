"""streamed-reply-header-maps-merge-listing-a-repeated-pair-once."""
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

CHECK = "streamed-reply-header-maps-merge-listing-a-repeated-pair-once"
GROUP = "response-streaming"
SERVICES = ["apigateway", "lambda"]

# x-repeat gives the same pair in both maps, x-mixed different values in each; x-lone-single
# and x-lone-multi are in one map only. The reply sets neither Content-Length nor
# Transfer-Encoding.
_HANDLER = r"""
exports.handler = awslambda.streamifyResponse(async (event, stream) => {
  stream = awslambda.HttpResponseStream.from(stream, {
    statusCode: 200,
    headers: { "x-repeat": "same", "x-mixed": "from-single", "x-lone-single": "only-single" },
    multiValueHeaders: {
      "x-repeat": ["same", "extra"], "x-mixed": ["mv-one", "mv-two"], "x-lone-multi": ["a1", "a2"],
    },
  });
  stream.write("merged-");
  stream.write("headers");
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


def _until_served(ctx, url: str):
    """Poll the stage until it serves 200; a fresh stage and grant answer 403 or 5xx first."""
    deadline = time.monotonic() + _left(ctx, 150.0)
    last = None
    while True:
        try:
            last = _signed_get(ctx, url)
        except OSError as exc:  # the stage host can take a moment to resolve
            last = (None, {}, repr(exc).encode())
        if last[0] == 200:
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"the stage never served 200; last {last[0]} {last[2][:200]!r}")
        time.sleep(2)


def _values(headers, name: str) -> list:
    """Every value of header `name`, one per field line or comma-separated element."""
    out = []
    for line in headers.get_all(name) or []:
        out.extend(part.strip() for part in line.split(","))
    return out


@tags(
    "axis:happy-path", "cap:c3", "cap:c6", "concern:data-plane", "dp:endpoint", "plane:data",
)
def run(ctx) -> None:
    """A streamed reply's headers and multiValueHeaders merge into one list: a pair given in both
    appears once, other values of one name all appear, and an unsized reply is sent chunked.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/response-transfer-mode-lambda.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    apigw = ctx.client("apigateway")

    role = ctx.unique_name("sim2real-xsvc-mvh-")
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

    fn = ctx.unique_name("sim2real-xsvc-mvh-")
    fn_arn = _function(ctx, lam, fn, role_arn)

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-mvh-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="hdrs")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="GET", authorizationType="AWS_IAM")
    apigw.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="GET", type="AWS_PROXY",
        integrationHttpMethod="POST",
        uri=(f"arn:aws:apigateway:{ctx.region}:lambda:path/2021-11-15/functions/{fn_arn}"
             "/response-streaming-invocations"),
        responseTransferMode="STREAM",
    )
    lam.add_permission(
        FunctionName=fn, StatementId="stage-get-hdrs", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/GET/hdrs",
    )
    apigw.create_deployment(restApiId=api_id, stageName="live")

    _status, headers, body = _until_served(ctx, f"{ctx.rest_api_url(api_id, 'live')}/hdrs")
    assert body == b"merged-headers", f"the body must be the two writes joined; got {body!r}"

    repeat = _values(headers, "x-repeat")
    assert sorted(repeat) == ["extra", "same"], (
        f"a pair given in both maps must appear once beside the name's other value; got {repeat!r}"
    )
    mixed = _values(headers, "x-mixed")
    assert sorted(mixed) == ["from-single", "mv-one", "mv-two"], (
        f"different values of one name in the two maps must all be merged; got {mixed!r}"
    )
    lone_multi = _values(headers, "x-lone-multi")
    assert sorted(lone_multi) == ["a1", "a2"], (
        f"a multiValueHeaders-only name must carry each of its values; got {lone_multi!r}"
    )
    lone_single = _values(headers, "x-lone-single")
    assert lone_single == ["only-single"], (
        f"a headers-only name must keep its single value; got {lone_single!r}"
    )
    assert (headers.get("transfer-encoding") or "").lower() == "chunked", (
        "a reply naming neither Content-Length nor Transfer-Encoding must be sent chunked; got "
        f"transfer-encoding={headers.get('transfer-encoding')!r} "
        f"content-length={headers.get('content-length')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
