"""runtime-rejects-unknown-profile."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'runtime-rejects-unknown-profile'
GROUP = 'data-plane'
SERVICES = ['cloudextensions', 'lambda', 'ssm', 'iam']

# Requests are signed with the function's own credentials, which the profile's default
# runtimeCredentials authentication verifies.
_FUNCTION_SOURCE = '''
import http.client
import json
import os

import botocore.session
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest


def handler(event, context):
    payload = json.dumps({"Name": event["name"]})
    request = AWSRequest(method="POST", url="http://localhost:5333/parameterstore", data=payload,
                         headers={"X-Amz-Target": "AmazonSSM.GetParameter",
                                  "Content-Type": "application/x-amz-json-1.1"})
    credentials = botocore.session.get_session().get_credentials().get_frozen_credentials()
    SigV4Auth(credentials, "ssm", os.environ["AWS_REGION"]).add_auth(request)
    conn = http.client.HTTPConnection("localhost", 5333, timeout=10)
    try:
        conn.request("POST", "/parameterstore", body=payload, headers=dict(request.headers))
        answer = conn.getresponse()
        return {"status": answer.status, "text": answer.read().decode()}
    finally:
        conn.close()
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


def _package() -> bytes:
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("app.py", _FUNCTION_SOURCE)
    return archive.getvalue()


def _remove_function(lam, name: str) -> None:
    """Delete the function and wait until GetFunction no longer finds it."""
    lam.delete_function(FunctionName=name)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return
        time.sleep(2)
    raise AssertionError(f"function {name} was still present 60s after DeleteFunction")


def _remove_role(iam, name: str) -> None:
    iam.delete_role_policy(RoleName=name, PolicyName="sync-and-read")
    iam.delete_role(RoleName=name)


def _read_through_runtime(lam, fn: str, name: str) -> dict:
    """Invoke the function once; it returns the runtime's HTTP status and body text."""
    result = lam.invoke(FunctionName=fn, Payload=json.dumps({"name": name}).encode())
    answer = json.loads(result["Payload"].read())
    assert "FunctionError" not in result, f"the function failed instead of answering: {answer!r}"
    return answer


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A runtime pointed at a profile that does not exist answers every extension call with
    HTTP 502 and PROFILE_NOT_FOUND, and serves the parameter once pointed at a real profile.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/cloud-extensions-profiles.html
    """
    cx = ctx.client("cloudextensions")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    name = "/" + ctx.unique_name("sim2real-behav-cx-cfg-")
    secretless = ctx.unique_name("plain-")
    ssm.put_parameter(Name=name, Value=secretless, Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))
    stored = ssm.get_parameter(Name=name)["Parameter"]

    role = ctx.unique_name("sim2real-behav-cx-fnrole-")
    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    made = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(assume),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="sync-and-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["cloudextensions:SyncState"], "Resource": ["*"]},
            {"Effect": "Allow", "Action": ["ssm:GetParameter"], "Resource": [stored["ARN"]]}]}))

    real = ctx.unique_name("sim2real-cx-")
    cx.create_profile(name=real, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cx.delete_profile(identifier=real),
                             "ResourceNotFoundException"))
    cx.create_profile_entry(profileIdentifier=real, extensionIdentifier="aws:parameterstore",
                            approve=["parameterStoreRead"])
    ghost = ctx.unique_name("sim2real-cx-")
    listed = [p["name"] for page in cx.get_paginator("list_profiles").paginate(name=ghost)
              for p in page["items"]]
    assert listed == [], f"a profile named like the never-created one exists: {listed!r}"

    layer = ssm.get_parameter(Name="/aws/service/aws-cloudextensions/lambda-layer-x86_64")
    fn = ctx.unique_name("sim2real-behav-cx-reader-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    spec = dict(FunctionName=fn, Runtime="python3.12", Handler="app.handler",
                Role=made["Role"]["Arn"], Code={"ZipFile": _package()},
                Layers=[layer["Parameter"]["Value"]], Timeout=30, MemorySize=256,
                Environment={"Variables": {"AWS_CLOUDEXTENSIONS_PROFILE": ghost}},
                Tags={"sim2real": CHECK})
    for attempt in range(1, 11):
        try:
            lam.create_function(**spec)
            break
        except ClientError as exc:
            # A new role takes a few seconds before Lambda can assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 10:
                raise
            time.sleep(min(2 * attempt, 10))
    ctx.on_cleanup(_teardown(lambda: _remove_function(lam, fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    refused = _read_through_runtime(lam, fn, name)
    assert refused["status"] == 502, f"an unknown profile answered {refused!r}, expected HTTP 502"
    assert json.loads(refused["text"]) == {
        "__type": "BadGatewayException",
        "message": "The runtime's profile doesn't exist. "
                   "Check the profile the runtime is configured with.",
        "reason": "PROFILE_NOT_FOUND",
    }, (
        f"the refusal body was {refused['text']!r}")
    assert secretless not in refused["text"], f"the refusal leaked the value: {refused['text']!r}"

    lam.update_function_configuration(
        FunctionName=fn, Environment={"Variables": {"AWS_CLOUDEXTENSIONS_PROFILE": real}})
    lam.get_waiter("function_updated_v2").wait(FunctionName=fn,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    served = _read_through_runtime(lam, fn, name)
    assert served["status"] == 200, f"the real profile answered {served!r}"
    parameter = json.loads(served["text"])["Parameter"]
    assert (parameter["Name"], parameter["Value"]) == (name, stored["Value"]), (
        f"the runtime served {parameter!r}, expected {name!r} = {stored['Value']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
