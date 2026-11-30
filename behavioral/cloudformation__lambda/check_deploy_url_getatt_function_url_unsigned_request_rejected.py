"""deploy-url-getatt-function-url-unsigned-request-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-url-getatt-function-url-unsigned-request-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_REVERSER = (
    "def handler(event, context):\n"
    "    word = (event.get('queryStringParameters') or {}).get('w', '')\n"
    "    return {'statusCode': 200, 'headers': {'content-type': 'text/plain'}, 'body': word[::-1]}\n"
)


def _stack_template(fn_name: str) -> str:
    """A function behind an IAM-authenticated URL whose address is exported through GetAtt."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Exec": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]}}},
            "Reverser": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["Exec", "Arn"]}, "Code": {"ZipFile": _REVERSER}}},
            "Endpoint": {"Type": "AWS::Lambda::Url", "Properties": {
                "TargetFunctionArn": {"Fn::GetAtt": ["Reverser", "Arn"]}, "AuthType": "AWS_IAM"}},
        },
        "Outputs": {"Address": {"Value": {"Fn::GetAtt": ["Endpoint", "FunctionUrl"]}}},
    })


def _status_when_done(cfn, stack_id: str, budget_s: float = 420.0) -> str:
    """Wait until no operation on the stack is in progress, then return its status."""
    limit = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("IN_PROGRESS"):
            return status
        if time.monotonic() > limit:
            raise AssertionError(f"stack is {status!r} after {budget_s:.0f}s")
        time.sleep(5)


def _delete(cfn, stack_id: str) -> None:
    """Delete the stack; anything but DELETE_COMPLETE raises."""
    cfn.delete_stack(StackName=stack_id)
    final = _status_when_done(cfn, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _tls(ctx) -> ssl.SSLContext:
    verify = ctx.http_verify
    if verify is False:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _get(ctx, url: str, signed: bool) -> tuple:
    """GET ``url`` (SigV4 for lambda when ``signed``): ``(status, lower-cased headers, body)``."""
    headers = {}
    if signed:
        creds = ctx.client("lambda")._request_signer._credentials
        assert creds is not None, "no credentials to sign the function URL request with"
        request = AWSRequest(method="GET", url=url, headers={})
        SigV4Auth(creds.get_frozen_credentials(), "lambda", ctx.region).add_auth(request)
        headers = dict(request.headers)
    dial, route = ctx.endpoint_route(url)
    req = urllib.request.Request(dial, method="GET", headers={**headers, **route})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read().decode()


def _signed_until_served(ctx, url: str) -> tuple:
    """A signed GET, retried with backoff while a just-created URL is not yet served (bounded)."""
    delay = 2.0
    for _ in range(8):
        answer = _get(ctx, url, signed=True)
        if answer[0] == 200:
            return answer
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    return answer


def _gone(fn) -> tuple:
    """``(code, message)`` that ``fn`` is refused with; success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got {got!r}")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:deploy",
      "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An AWS::Lambda::Url exposes the URL Lambda minted through GetAtt FunctionUrl; with AuthType
    AWS_IAM that URL runs the handler for a signed GET and refuses an unsigned one with 403.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-xsvc-urlget-")
    stack = ctx.unique_name("sim2real-xsvc-urlgetstk-")

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_stack_template(fn_name), Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete(cfn, sid))
    status = _status_when_done(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}, expected CREATE_COMPLETE"

    outputs = {o["OutputKey"]: o["OutputValue"] for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    address = outputs["Address"]
    config = lam.get_function_url_config(FunctionName=fn_name)
    assert config["FunctionUrl"] == address, "GetAtt FunctionUrl differs from GetFunctionUrlConfig's FunctionUrl"
    assert config["AuthType"] == "AWS_IAM", f"URL AuthType reads back as {config['AuthType']!r}"
    parts = urllib.parse.urlsplit(address)
    assert (parts.scheme, parts.path, parts.query) == ("https", "/", ""), (
        f"FunctionUrl scheme/path/query are {(parts.scheme, parts.path, parts.query)!r}, expected https, '/', ''")

    word = uuid.uuid4().hex
    target = f"{address}?w={word}"
    code, _, body = _signed_until_served(ctx, target)
    assert (code, body) == (200, word[::-1]), (
        f"signed GET answered {code} with body {body[:200]!r}, expected 200 with the reversed word")

    code, headers, body = _get(ctx, target, signed=False)
    assert code == 403, f"unsigned GET answered {code}, expected 403"
    assert json.loads(body) == {"Message": "Forbidden"}, f"unsigned GET body is {body[:200]!r}"
    assert headers.get("x-amzn-errortype") == "AccessDeniedException", (
        f"unsigned GET x-amzn-ErrorType is {headers.get('x-amzn-errortype')!r}, expected AccessDeniedException")

    code, _, body = _get(ctx, target, signed=True)
    assert (code, body) == (200, word[::-1]), (
        f"signed GET after the refusal answered {code} with {body[:200]!r}, expected the reversed word")

    _delete(cfn, stack_id)
    after = _gone(lambda: lam.get_function(FunctionName=fn_name))
    fn_arn = f"arn:{stack_id.split(':')[1]}:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    assert after == ("ResourceNotFoundException", f"Function not found: {fn_arn}"), (
        f"GetFunction after the stack delete returned {after!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
