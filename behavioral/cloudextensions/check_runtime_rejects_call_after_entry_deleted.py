"""runtime-rejects-call-after-entry-deleted."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'runtime-rejects-call-after-entry-deleted'
GROUP = 'data-plane'
SERVICES = ['cloudextensions', 'lambda', 'ssm', 'iam']

_CODE = '''
import json
import os
from urllib import error, request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

URL = "http://localhost:5333/parameterstore"


def handler(event, context):
    creds = Credentials(os.environ["AWS_ACCESS_KEY_ID"], os.environ["AWS_SECRET_ACCESS_KEY"],
                        os.environ.get("AWS_SESSION_TOKEN"))
    body = json.dumps({"Name": event["parameter"]}).encode()
    req = AWSRequest("POST", URL, data=body, headers={
        "Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": "AmazonSSM.GetParameter"})
    SigV4Auth(creds, "ssm", os.environ["AWS_REGION"]).add_auth(req)
    try:
        resp = request.urlopen(request.Request(URL, body, dict(req.headers), method="POST"),
                               timeout=10)
        code, raw = resp.status, resp.read()
    except error.HTTPError as exc:
        code, raw = exc.code, exc.read()
    return {"code": code, "raw": raw.decode()}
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


def _drop_function(lam, fn: str, *, reads: int = 10, budget_s: float = 50.0) -> None:
    """Delete the function, then poll until GetFunction reports it gone; a read that still
    finds it backs off and reads again, and only spent reads or budget raise."""
    lam.delete_function(FunctionName=fn)
    deadline = time.monotonic() + budget_s
    for attempt in range(reads):
        try:
            lam.get_function(FunctionName=fn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            break
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"function {fn} still readable after DeleteFunction")


def _drop_role(iam, role: str) -> None:
    iam.delete_role_policy(RoleName=role, PolicyName="extension-access")
    iam.delete_role(RoleName=role)


def _fresh_environment(lam, fn: str, profile: str, generation: int) -> None:
    """A configuration change makes the next invoke start a new execution environment,
    whose runtime loads the profile as it stands now."""
    lam.update_function_configuration(FunctionName=fn, Environment={"Variables": {
        "AWS_CLOUDEXTENSIONS_PROFILE": profile, "CONFIG_GENERATION": str(generation)}})
    lam.get_waiter("function_updated_v2").wait(FunctionName=fn,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _get(lam, fn: str, parameter: str) -> dict:
    out = lam.invoke(FunctionName=fn, Payload=json.dumps({"parameter": parameter}).encode())
    reply = json.loads(out["Payload"].read())
    assert "FunctionError" not in out, f"the handler raised: {reply!r}"
    return reply


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Deleting a profile entry removes its extension from a runtime that loads the profile
    afresh, so the interface refuses calls, and adding the entry back restores it.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/cloud-extensions-profiles.html
    """
    cx = ctx.client("cloudextensions")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    parameter = "/" + ctx.unique_name("sim2real-behav-cx-entry-")
    content = ctx.unique_name("v-")
    ssm.put_parameter(Name=parameter, Value=content, Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=parameter), "ParameterNotFound"))
    parameter_arn = ssm.get_parameter(Name=parameter)["Parameter"]["ARN"]

    role = ctx.unique_name("sim2real-behav-cx-exec-")
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"Service": "lambda.amazonaws.com"}}]}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="extension-access", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "ssm:GetParameter", "Resource": parameter_arn},
            {"Effect": "Allow", "Action": "cloudextensions:SyncState", "Resource": "*"}]}))

    profile = ctx.unique_name("sim2real-cx-")
    profile_id = cx.create_profile(name=profile, tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: cx.delete_profile(identifier=profile_id),
                             "ResourceNotFoundException"))
    first = cx.create_profile_entry(profileIdentifier=profile_id,
                                    extensionIdentifier="aws:parameterstore",
                                    approve=["parameterStoreRead"])["id"]

    layer_arn = ssm.get_parameter(
        Name="/aws/service/aws-cloudextensions/lambda-layer-x86_64")["Parameter"]["Value"]
    fn = ctx.unique_name("sim2real-behav-cx-entryfn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    attempt = 0
    while True:
        attempt += 1
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="main.handler", Role=role_arn,
                Code={"ZipFile": _bundle()}, Layers=[layer_arn], Timeout=30, MemorySize=256,
                Environment={"Variables": {"AWS_CLOUDEXTENSIONS_PROFILE": profile}},
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # IAM propagation: Lambda cannot assume a role created moments ago.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt >= 10:
                raise
            time.sleep(min(attempt * 2, 10))
    ctx.on_cleanup(_teardown(lambda: _drop_function(lam, fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    before = _get(lam, fn, parameter)
    assert before["code"] == 200, f"with the entry in place the runtime answered {before!r}"
    assert json.loads(before["raw"])["Parameter"]["Value"] == content, (
        f"the runtime served {before['raw']!r}, expected the value {content!r}")

    cx.delete_profile_entry(profileIdentifier=profile_id, identifier=first)
    try:
        stale = cx.get_profile_entry(profileIdentifier=profile_id, identifier=first)
    except ClientError as exc:
        stale = exc.response["Error"]
    assert (stale.get("Code"), stale.get("Message")) == (
        "ResourceNotFoundException", "Resource cannot be found"), (
        f"reading the deleted entry gave {stale!r}")
    _fresh_environment(lam, fn, profile, 2)

    after = _get(lam, fn, parameter)
    assert after["code"] == 400, f"with no entry the runtime answered {after!r}"
    assert content not in after["raw"], f"the refusal carried the value: {after['raw']!r}"
    assert json.loads(after["raw"]) == {
        "__type": "ValidationException",
        "message": "No operation matches the request",
        "reason": "UNKNOWN_OPERATION",
    }, f"the refusal body was {after['raw']!r}"

    second = cx.create_profile_entry(profileIdentifier=profile_id,
                                     extensionIdentifier="aws:parameterstore",
                                     approve=["parameterStoreRead"])["id"]
    assert second != first, f"the re-created entry reused the deleted entry's id {first!r}"
    _fresh_environment(lam, fn, profile, 3)

    restored = _get(lam, fn, parameter)
    assert restored["code"] == 200, f"with the entry restored the runtime answered {restored!r}"
    assert json.loads(restored["raw"])["Parameter"]["Value"] == content, (
        f"the restored runtime served {restored['raw']!r}, expected {content!r}")


def _bundle() -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, mode="w") as archive:
        archive.writestr("main.py", _CODE)
    return data.getvalue()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
