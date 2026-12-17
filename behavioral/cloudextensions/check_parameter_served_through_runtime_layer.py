"""parameter-served-through-runtime-layer."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'parameter-served-through-runtime-layer'
GROUP = 'data-plane'
SERVICES = ['cloudextensions', 'lambda', 'ssm', 'iam']

_LAYER_PARAMETER = "/aws/service/aws-cloudextensions/lambda-layer-x86_64"

# The function signs each request with its own credentials (runtimeCredentials authentication)
# and posts it to the Parameter Store interface the runtime serves on localhost.
_HANDLER = '''
import json
import os
import urllib.error
import urllib.request

import botocore.session
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest

ENDPOINT = "http://localhost:5333/parameterstore"


def handler(event, context):
    data = json.dumps(event["body"]).encode()
    headers = {"X-Amz-Target": "AmazonSSM." + event["target"],
               "Content-Type": "application/x-amz-json-1.1"}
    signed = AWSRequest(method="POST", url=ENDPOINT, data=data, headers=headers)
    creds = botocore.session.get_session().get_credentials().get_frozen_credentials()
    SigV4Auth(creds, "ssm", os.environ["AWS_REGION"]).add_auth(signed)
    req = urllib.request.Request(ENDPOINT, data=data, headers=dict(signed.headers), method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return {"status": resp.status, "body": resp.read().decode()}
    except urllib.error.HTTPError as exc:
        return {"status": exc.code, "body": exc.read().decode()}
'''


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
                    budget_s: float = 60.0) -> None:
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _create_function(lam, **kwargs) -> None:
    """CreateFunction, retried while the new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _delete_function(lam, name: str) -> None:
    """Delete the function, then poll until a read reports it gone."""
    lam.delete_function(FunctionName=name)
    for _ in range(30):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"function {name} still readable after its delete")


def _delete_role(iam, role: str) -> None:
    iam.delete_role_policy(RoleName=role, PolicyName="runtime")
    iam.delete_role(RoleName=role)


def _call(lam, fn: str, target: str, body: dict) -> dict:
    out = lam.invoke(FunctionName=fn, Payload=json.dumps({"target": target, "body": body}).encode())
    payload = json.loads(out["Payload"].read())
    assert "FunctionError" not in out, f"the function raised: {payload!r}"
    return payload


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A function running the runtime layer under a profile that approves Parameter Store reads
    is served a parameter's value on the runtime's local interface, and a batch read there
    names the missing parameter it could not return.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/cloud-extensions-ext-parameter-store-using.html
    """
    cx = ctx.client("cloudextensions")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    param = "/" + ctx.unique_name("sim2real-behav-cx-param-")
    missing = "/" + ctx.unique_name("sim2real-behav-cx-absent-")
    value = ctx.unique_name("served-value-")
    ssm.put_parameter(Name=param, Value=value, Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=param), "ParameterNotFound"))
    param_arn = ssm.get_parameter(Name=param)["Parameter"]["ARN"]
    missing_arn = param_arn[: -len(param)] + missing

    role = ctx.unique_name("sim2real-behav-cx-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="runtime", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "cloudextensions:SyncState", "Resource": "*"},
            {"Effect": "Allow", "Action": ["ssm:GetParameter", "ssm:GetParameters"],
             "Resource": [param_arn, missing_arn]}]}))

    profile = ctx.unique_name("sim2real-cx-")
    created = cx.create_profile(name=profile, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cx.delete_profile(identifier=profile),
                             "ResourceNotFoundException"))
    entry = cx.create_profile_entry(profileIdentifier=created["id"],
                                    extensionIdentifier="aws:parameterstore",
                                    approve=["parameterStoreRead"])
    assert entry["approvedCapabilities"].keys() == {"parameterStoreRead"}, (
        f"the entry approved {sorted(entry['approvedCapabilities'])!r}")

    layer = ssm.get_parameter(Name=_LAYER_PARAMETER)["Parameter"]["Value"]
    fn = ctx.unique_name("sim2real-behav-cx-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(lam, FunctionName=fn, Runtime="python3.12", Handler="index.handler",
                     Role=role_arn, Code={"ZipFile": _zip()}, Layers=[layer], Timeout=30,
                     MemorySize=256, Architectures=["x86_64"],
                     Environment={"Variables": {"AWS_CLOUDEXTENSIONS_PROFILE": profile}},
                     Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: _delete_function(lam, fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    one = _call(lam, fn, "GetParameter", {"Name": param})
    assert one["status"] == 200, f"GetParameter through the runtime answered {one!r}"
    got = json.loads(one["body"])["Parameter"]
    assert (got["Name"], got["Value"], got["Type"], got["Version"]) == (param, value, "String", 1), (
        f"the runtime served {got!r} for the parameter just written")
    assert got["ARN"] == param_arn, f"served ARN {got['ARN']!r} differs from {param_arn!r}"

    both = _call(lam, fn, "GetParameters", {"Names": [param, missing]})
    assert both["status"] == 200, f"GetParameters through the runtime answered {both!r}"
    batch = json.loads(both["body"])
    assert [p["Value"] for p in batch["Parameters"]] == [value], (
        f"the batch returned parameters {batch['Parameters']!r}")
    assert batch["InvalidParameters"] == [missing], (
        f"the batch named {batch['InvalidParameters']!r} as invalid, expected only {missing!r}")

    direct = ssm.get_parameter(Name=param)["Parameter"]
    assert direct["Value"] == got["Value"], (
        f"Parameter Store holds {direct['Value']!r} but the runtime served {got['Value']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
