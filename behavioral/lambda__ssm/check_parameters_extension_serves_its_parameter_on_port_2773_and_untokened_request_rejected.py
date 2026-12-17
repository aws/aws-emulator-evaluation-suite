"""parameters-extension-serves-its-parameter-on-port-2773-and-untokened-request-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parameters-extension-serves-its-parameter-on-port-2773-and-untokened-request-rejected"
GROUP = "extensions"
SERVICES = ["lambda", "ssm"]

ARCH = "arm64"

# The handler asks the extension's local HTTP server for the parameters the event names, with or
# without the session token header, and returns each status and body. The token never leaves.
_SOURCE = """\
import os
import urllib.error
import urllib.parse
import urllib.request


def _get(name, with_token):
    url = "http://localhost:2773/systemsmanager/parameters/get?name=" + urllib.parse.quote(name, safe="")
    headers = {}
    if with_token:
        headers["X-Aws-Parameters-Secrets-Token"] = os.environ["AWS_SESSION_TOKEN"]
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=10) as r:
            return {"status": r.status, "body": r.read().decode()}
    except urllib.error.HTTPError as exc:
        return {"status": exc.code, "body": exc.read().decode()}


def handler(event, context):
    return [_get(item["name"], item["with_token"]) for item in event["requests"]]
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_ROLE_PENDING = "The role defined for the function cannot be assumed by Lambda."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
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


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("fetcher.py", source)
    return buf.getvalue()


def _create(lam, **kwargs) -> None:
    """CreateFunction, retried with backoff only while the new role is still propagating."""
    delay = 2.0
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err.get("Message") != _ROLE_PENDING or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _ask(lam, fn: str, requests: list[dict]) -> list[dict]:
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"requests": requests}).encode())
    raw = resp["Payload"].read()
    assert "FunctionError" not in resp, f"the fetcher failed: {resp.get('FunctionError')!r} {raw!r}"
    return json.loads(raw)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """The AWS Parameters and Secrets Lambda Extension on localhost:2773 returns a parameter the check
    created, as GetParameter would, to a request carrying the session token, and refuses the same
    request without the token.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/ps-integration-lambda-extensions.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    ssm = ctx.client("ssm")

    prefix = "/" + ctx.unique_name("sim2real-behav-ext-")
    name = f"{prefix}/greeting"
    value = ctx.unique_name("hello-")
    ssm.put_parameter(Name=name, Value=value, Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))
    param_arn = ssm.get_parameter(Name=name)["Parameter"]["ARN"]

    # The AWS-published extension layer for this Region and architecture.
    layer_arn = ssm.get_parameter(
        Name="/aws/service/aws-parameters-and-secrets-lambda-extension/arm64/latest"
    )["Parameter"]["Value"]

    role = ctx.unique_name("sim2real-behav-ext-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-one-parameter", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "ssm:GetParameter", "Resource": param_arn}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-one-parameter"),
        "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-behav-ext-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create(
        lam, FunctionName=fn, Runtime="python3.12", Handler="fetcher.handler", Role=role_arn,
        Code={"ZipFile": _package(_SOURCE)}, Architectures=[ARCH], MemorySize=256, Timeout=30,
        Layers=[layer_arn], Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    tokened, untokened = _ask(lam, fn, [
        {"name": name, "with_token": True},
        {"name": name, "with_token": False},
    ])

    assert tokened["status"] == 200, f"the tokened request answered {tokened!r}"
    param = json.loads(tokened["body"])["Parameter"]
    got = (param["Name"], param["Value"], param["Type"], param["Version"], param["ARN"])
    assert got == (name, value, "String", 1, param_arn), f"the extension returned {param!r}"

    assert untokened == {"status": 401, "body": "bad session token or header key"}, (
        f"the request without the session token answered {untokened!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
