"""lambda-unsigned-get-to-an-iam-function-url-from-another-function-is-forbidden."""
from __future__ import annotations

import json
import time
import zipfile
from io import BytesIO

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-unsigned-get-to-an-iam-function-url-from-another-function-is-forbidden"
GROUP = "in-function-http"
SERVICES = ["lambda"]

_TAGS = {"sim2real": CHECK}

# The caller signs with its runtime SDK's SigV4 signer and dials the URL with urllib.
_CALLER = r"""
import os
import urllib.error
import urllib.request

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest


def handler(event, context):
    headers = {}
    if event['sign']:
        creds = boto3.Session().get_credentials().get_frozen_credentials()
        request = AWSRequest(method='GET', url=event['url'])
        SigV4Auth(creds, event['service'], os.environ['AWS_REGION']).add_auth(request)
        headers = dict(request.headers)
    try:
        with urllib.request.urlopen(urllib.request.Request(event['url'], headers=headers),
                                    timeout=20) as resp:
            status, body = resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        status, body = exc.code, exc.read().decode()
    if event['sign'] and status == 403:
        return {'propagating': True, 'status': status, 'body': body}
    return {'status': status, 'body': body}
"""

_TARGET = r"""
import os


def handler(event, context):
    return {'statusCode': 200, 'headers': {'content-type': 'text/plain'},
            'body': os.environ['REPLY']}
"""


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An unsigned GET from a function to another function's AWS_IAM function URL is refused with
    403 Forbidden, while the same GET signed with SigV4 gets the target's reply.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    reply = ctx.unique_name("pong-")
    _, target_role = _role(ctx, iam, "sim2real-fnurl-target-role-", [])
    target = _function(ctx, lam, "sim2real-fnurl-target-", target_role, "python3.13",
                       "index.handler", _zip({"index.py": _TARGET}),
                       Environment={"Variables": {"REPLY": reply}})
    url = lam.create_function_url_config(FunctionName=target, AuthType="AWS_IAM")["FunctionUrl"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_url_config(FunctionName=target),
                             "ResourceNotFoundException"))
    target_arn = lam.get_function_configuration(FunctionName=target)["FunctionArn"]
    _, caller_role = _role(ctx, iam, "sim2real-fnurl-caller-role-", [{
        "Effect": "Allow", "Action": ["lambda:InvokeFunctionUrl", "lambda:InvokeFunction"],
        "Resource": target_arn}])
    caller = _function(ctx, lam, "sim2real-fnurl-caller-", caller_role, "python3.13",
                       "index.handler", _zip({"index.py": _CALLER}))

    control = _invoke(ctx, lam, caller, {"url": url, "sign": True, "service": "lambda"})
    assert (control["status"], control["body"]) == (200, reply), (
        f"the signed GET to the function URL answered {control!r}, expected 200 with {reply!r}"
    )
    got = _invoke(ctx, lam, caller, {"url": url, "sign": False, "service": "lambda"})
    assert (got["status"], json.loads(got["body"])) == (403, {"Message": "Forbidden"}), (
        f"the unsigned GET to the function URL answered {got!r}, expected 403 Forbidden"
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless it is one of *not_found*."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s):
    """A wait's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = None if ctx is None else ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = None if ctx is None else ctx.time_left()
    return left is not None and left <= 6.0


def _role(ctx, iam, prefix: str, statements: list[dict]) -> tuple[str, str]:
    """A Lambda execution role holding only *statements*; no log writes, so no log group is left."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return name, arn


def _zip(files: dict[str, bytes | str]) -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, data in sorted(files.items()):
            zf.writestr(path, data)
    return buf.getvalue()


def _function(ctx, lam, prefix: str, role_arn: str, runtime: str, handler: str, code: bytes,
              **extra) -> str:
    """Create a function, retrying while its new role propagates, and wait until it is Active."""
    name = ctx.unique_name(prefix)
    deadline = time.monotonic() + _budget_s(ctx, 90.0)
    while True:
        try:
            lam.create_function(
                FunctionName=name, Runtime=runtime, Role=role_arn, Handler=handler,
                Code={"ZipFile": code}, Timeout=30, MemorySize=512, Tags=_TAGS, **extra,
            )
            break
        except ClientError as exc:
            propagating = (exc.response["Error"]["Code"] == "InvalidParameterValueException"
                           and "assumed" in str(exc))
            if not propagating or time.monotonic() > deadline:
                if propagating and _budget_spent(ctx):
                    raise TimeoutError("run budget ended while the role propagated") from exc
                raise
            time.sleep(2.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    timeout = _budget_s(ctx, 150.0)
    deadline = time.monotonic() + timeout
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf["State"] == "Active":
            return name
        assert conf["State"] == "Pending", f"function {name} became {conf['State']!r}: {conf!r}"
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended while {name} was Pending")
            raise AssertionError(f"function {name} still Pending after {timeout:.0f}s")
        time.sleep(2.0)


def _invoke(ctx, lam, name: str, event: dict) -> dict:
    """Invoke and decode; a handler error fails the check with the runtime's error payload.

    Retries while a just-granted permission is still denied inside the function.
    """
    deadline = time.monotonic() + _budget_s(ctx, 60.0)
    while True:
        response = lam.invoke(FunctionName=name, Payload=json.dumps(event).encode())
        payload = json.loads(response["Payload"].read() or b"null")
        assert "FunctionError" not in response, (
            f"{name} raised {response['FunctionError']!r}: {payload!r}"
        )
        if not (isinstance(payload, dict) and payload.get("propagating")):
            return payload
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended while {name}'s role was denied")
            raise AssertionError(f"{name}'s role was still denied: {payload!r}")
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
