"""function-url-updated-to-response-stream-answers-chunked."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-url-updated-to-response-stream-answers-chunked"
GROUP = "function-url"
SERVICES = ["lambda"]

_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_LINES = ["alpha\n", "bravo\n", "charlie\n"]

_HANDLER = """
export const handler = awslambda.streamifyResponse(async (event, responseStream) => {
  responseStream.setContentType("text/plain");
  for (const line of %s) {
    responseStream.write(line);
  }
  responseStream.end();
});
""" % json.dumps(_LINES)


def _zip(name: str, body: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, body)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 40.0) -> None:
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
                raise AssertionError(f"log group {name} kept coming back for {budget_s}s")
            time.sleep(interval_s)


def _execution_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-urlmode-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY),
                             "NoSuchEntity"))
    return arn


def _create_function(lam, fn: str, role_arn: str) -> None:
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="nodejs22.x", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip("index.mjs", _HANDLER)}, Timeout=10,
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            # A new execution role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException" and "assume" in msg:
                time.sleep(min(2 ** attempt, 10))
                continue
            raise
    raise AssertionError("the execution role never became assumable by Lambda")


def _wait_active(lam, fn: str, budget_s: float = 120.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        state = lam.get_function_configuration(FunctionName=fn).get("State")
        if state == "Active":
            return
        if state == "Failed" or time.monotonic() > deadline:
            raise AssertionError(f"function did not become Active; State={state!r}")
        time.sleep(2)


def _signed_get(ctx, url: str) -> tuple[int, dict, str]:
    """SigV4-signed GET of an AWS_IAM function URL: ``(status, lowered headers, body)``."""
    dial, _headers = ctx.endpoint_route(url)
    frozen = ctx.client("lambda")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method="GET", url=dial)
    SigV4Auth(frozen, "lambda", ctx.region).add_auth(req)
    resp = requests.get(dial, headers=dict(req.headers.items()), timeout=30,
                        verify=ctx.http_verify)
    return resp.status_code, {k.lower(): v for k, v in resp.headers.items()}, resp.text


def _poll_get(ctx, url: str, done, what: str, budget_s: float = 90.0):
    """Signed GETs until ``done(answer)``; a URL's auth and mode settle shortly after a change."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = _signed_get(ctx, url)
        if done(answer):
            return answer
        if time.monotonic() > deadline:
            status, headers, body = answer
            raise AssertionError(
                f"{what} never held within {budget_s:.0f}s; last answer {status} "
                f"headers={headers!r} body={body[:200]!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "cap:c6", "concern:data-plane", "plane:data", "dp:endpoint",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A function URL created BUFFERED answers with a Content-Length; after UpdateFunctionUrlConfig
    sets InvokeMode RESPONSE_STREAM the same URL streams the handler's writes chunked.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-response-streaming.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    expected_body = "".join(_LINES)

    role_arn = _execution_role(ctx, iam)
    fn = ctx.unique_name("sim2real-urlmode-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _wait_active(lam, fn)

    created = lam.create_function_url_config(FunctionName=fn, AuthType="AWS_IAM",
                                           InvokeMode="BUFFERED")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_url_config(FunctionName=fn),
                             "ResourceNotFoundException"))
    url = created["FunctionUrl"]
    assert not (problem := ctx.published_url_mismatch(url)), problem
    assert created.get("InvokeMode") == "BUFFERED", (
        f"a URL created BUFFERED reports InvokeMode {created.get('InvokeMode')!r}"
    )

    status, headers, body = _poll_get(ctx, url, lambda a: a[0] == 200,
                                      "a 200 from the BUFFERED URL")
    assert body == expected_body, f"the BUFFERED URL answered body {body!r}, expected {expected_body!r}"
    assert headers.get("content-length") == str(len(expected_body.encode())), (
        f"a BUFFERED URL knows the body length up front; headers were {headers!r}"
    )

    updated = lam.update_function_url_config(FunctionName=fn, InvokeMode="RESPONSE_STREAM")
    assert updated["InvokeMode"] == "RESPONSE_STREAM", (
        f"UpdateFunctionUrlConfig answered InvokeMode {updated['InvokeMode']!r}"
    )
    stored = lam.get_function_url_config(FunctionName=fn)
    assert stored["InvokeMode"] == "RESPONSE_STREAM", (
        f"GetFunctionUrlConfig reports InvokeMode {stored['InvokeMode']!r} after the update"
    )
    assert stored["FunctionUrl"] == url, (
        f"the update moved the function URL from {url!r} to {stored['FunctionUrl']!r}"
    )

    status, headers, body = _poll_get(
        ctx, url, lambda a: a[0] == 200 and a[1].get("transfer-encoding") == "chunked",
        "a chunked 200 from the RESPONSE_STREAM URL",
    )
    assert body == expected_body, (
        f"the RESPONSE_STREAM URL streamed body {body!r}, expected {expected_body!r}"
    )
    assert "content-length" not in headers, (
        f"a streamed answer carries no Content-Length, got {headers.get('content-length')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
