"""deploy-cfn-function-code-location-presigned-for-ten-minutes-serves-the-inline-code."""
from __future__ import annotations

import base64
import calendar
import hashlib
import io
import json
import ssl
import time
import urllib.parse
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-function-code-location-presigned-for-ten-minutes-serves-the-inline-code"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAG = {"Key": "sim2real", "Value": "code-location-window"}
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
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
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 60.0))


def _wait_stack(cfn, name: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
        status = stack["StackStatus"]
        if not status.endswith("_IN_PROGRESS") and status != "REVIEW_IN_PROGRESS":
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {name} still {status} after {budget_s}s")
        time.sleep(2)


def _delete_stack(cfn, name: str) -> None:
    try:
        cfn.delete_stack(StackName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    deadline = time.monotonic() + 240
    while True:
        try:
            status = cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack {name} did not delete: {status}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """GetFunction on a stack-deployed function returns a URL presigned for 600 seconds from now
    that downloads a package holding the template's inline code, its hash equal to CodeSha256.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_GetFunction.html
    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_FunctionCodeLocation.html
    """
    lam = ctx.client("lambda")
    cfn = ctx.client("cloudformation")
    logs = ctx.client("logs")

    fn = ctx.unique_name("sim2real-xsvc-codeloc-fn-")
    stack = ctx.unique_name("sim2real-xsvc-codeloc-")
    marker = ctx.unique_name("inline-")
    source = (
        "def handler(event, context):\n"
        f"    return {{'marker': {marker!r}}}\n"
    )

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    cfn.create_stack(
        StackName=stack, Tags=[_TAG],
        Capabilities=["CAPABILITY_IAM"],
        TemplateBody=json.dumps({"Resources": {
            "Exec": {
                "Type": "AWS::IAM::Role",
                "Properties": {"AssumeRolePolicyDocument": json.loads(_TRUST), "Tags": [_TAG]},
            },
            "Fn": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn, "Runtime": "python3.12", "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["Exec", "Arn"]}, "Code": {"ZipFile": source},
                    "Tags": [_TAG],
                },
            },
        }}),
    )
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack))
    status = _wait_stack(cfn, stack, _budget(ctx, 300.0))["StackStatus"]
    assert status == "CREATE_COMPLETE", f"function stack ended {status!r}"

    asked_at = time.time()
    got = lam.get_function(FunctionName=fn)
    answered_at = time.time()
    location = got["Code"]["Location"]
    sha = got["Configuration"]["CodeSha256"]

    query = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)
    assert query.get("X-Amz-Expires") == ["600"], (
        f"the package URL should be presigned for 600 s; X-Amz-Expires={query.get('X-Amz-Expires')!r}"
    )
    stamp = query.get("X-Amz-Date", [""])[0]
    assert len(stamp) == 16, f"the package URL carries no SigV4 signing time: {stamp!r}"
    signed_at = calendar.timegm(time.strptime(stamp, "%Y%m%dT%H%M%SZ"))
    # The window runs from the signing instant, so the URL is signed while GetFunction answers;
    # the slack covers the stamp's one-second resolution and host clock skew.
    assert asked_at - 30 <= signed_at <= answered_at + 30, (
        f"the URL was signed {signed_at - asked_at:.0f} s from the GetFunction call"
    )

    with urllib.request.urlopen(ctx.endpoint_url(location), timeout=60,
                                context=_ssl_context(ctx.http_verify)) as resp:
        package = resp.read()
    digest = base64.b64encode(hashlib.sha256(package).digest()).decode()
    assert digest == sha, f"the downloaded package hashes to {digest!r}, CodeSha256 is {sha!r}"
    with zipfile.ZipFile(io.BytesIO(package)) as zf:
        names = zf.namelist()
        assert names == ["index.py"], f"the inline code package holds {names!r}"
        text = zf.read("index.py").decode()
    assert marker in text, f"the package does not hold the template's inline code: {text!r}"

    out = lam.invoke(FunctionName=fn, Payload=b"{}")
    assert json.loads(out["Payload"].read()) == {"marker": marker}, "the function ran other code"


def _ssl_context(verify) -> ssl.SSLContext:
    if verify is True:
        return ssl.create_default_context()
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
