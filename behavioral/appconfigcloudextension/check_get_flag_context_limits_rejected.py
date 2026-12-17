"""get-flag-context-limits-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-flag-context-limits-rejected"
GROUP = "limits"
SERVICES = ["appconfigcloudextension"]

_APPCONFIG_ID = re.compile(r"[a-z0-9]{4,7}")
_LAYER_PARAMETER = "/aws/service/aws-cloudextensions/lambda-layer-x86_64"

# Runs inside the function: forwards each request to the local extension and reports what came back.
_HANDLER = '''
import json
import urllib.error
import urllib.request


def handler(event, context):
    answers = []
    for item in event["requests"]:
        req = urllib.request.Request(
            "http://localhost:5333/appconfig/",
            data=json.dumps(item["params"]).encode(),
            method="POST",
            headers={
                "X-Amz-Target": "AppConfig." + item["operation"],
                "Content-Type": "application/x-amz-json-1.1",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                status, headers, raw = resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as err:
            status, headers, raw = err.code, err.headers, err.read()
        answers.append({
            "status": status,
            "errortype": headers.get("X-Amzn-Errortype"),
            "contentType": headers.get("Content-Type"),
            "body": json.loads(raw) if raw else None,
        })
    return answers
'''


def _teardown(undo, *not_found: str):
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
    """Delete ``name`` until several consecutive reads find it absent; raise if it keeps returning."""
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _invoke(lam, fn: str, requests: list) -> list:
    out = lam.invoke(FunctionName=fn, Payload=json.dumps({"requests": requests}).encode())
    payload = out["Payload"].read().decode()
    assert "FunctionError" not in out, f"the function failed: {out.get('FunctionError')!r} {payload[:400]!r}"
    return json.loads(payload)


_FLAG = "gate"
# The first variant whose rule matches wins; with no match the flag answers its default variant.
_FLAGS = {
    "version": "1",
    "flags": {_FLAG: {"name": _FLAG}},
    "values": {_FLAG: {"_variants": [
        {"name": "hundredth", "enabled": True, "rule": '(eq $k99 "on")'},
        {"name": "longvalue", "enabled": True, "rule": '(begins_with $note "mark")'},
        {"name": "base", "enabled": False},
    ]}},
}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:endpoint", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """GetFlag evaluates variant rules against a context of 100 entries and a value of 1024
    characters, and refuses a 101st entry or a 1025-character value with a ValidationException.
    """
    appconfig = ctx.client("appconfig")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ssm = ctx.client("ssm")
    cx = ctx.client("cloudextensions")

    stem = ctx.unique_name("sim2real-")
    tag = {"sim2real": CHECK}

    app_id = appconfig.create_application(Name=stem, Tags=tag)["Id"]
    assert _APPCONFIG_ID.fullmatch(app_id), f"application Id has {len(app_id)} chars"
    ctx.on_cleanup(_teardown(lambda: appconfig.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    env_id = appconfig.create_environment(ApplicationId=app_id, Name="live", Tags=tag)["Id"]
    assert _APPCONFIG_ID.fullmatch(env_id), f"environment Id has {len(env_id)} chars"
    ctx.on_cleanup(_teardown(lambda: appconfig.delete_environment(
        ApplicationId=app_id, EnvironmentId=env_id, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    prof_id = appconfig.create_configuration_profile(
        ApplicationId=app_id, Name="flags", LocationUri="hosted",
        Type="AWS.AppConfig.FeatureFlags", Tags=tag)["Id"]
    assert _APPCONFIG_ID.fullmatch(prof_id), f"configuration profile Id has {len(prof_id)} chars"
    ctx.on_cleanup(_teardown(lambda: appconfig.delete_configuration_profile(
        ApplicationId=app_id, ConfigurationProfileId=prof_id, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    version = appconfig.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=prof_id,
        Content=json.dumps(_FLAGS).encode(), ContentType="application/json")["VersionNumber"]
    ctx.on_cleanup(_teardown(lambda: appconfig.delete_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=prof_id, VersionNumber=version),
        "ResourceNotFoundException"))
    strategy_id = appconfig.create_deployment_strategy(
        Name=stem + "-now", DeploymentDurationInMinutes=0, FinalBakeTimeInMinutes=0,
        GrowthFactor=100, ReplicateTo="NONE", Tags=tag)["Id"]
    assert _APPCONFIG_ID.fullmatch(strategy_id), f"strategy Id has {len(strategy_id)} chars"
    ctx.on_cleanup(_teardown(lambda: appconfig.delete_deployment_strategy(
        DeploymentStrategyId=strategy_id), "ResourceNotFoundException"))
    number = appconfig.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy_id,
        ConfigurationProfileId=prof_id, ConfigurationVersion=str(version), Tags=tag,
    )["DeploymentNumber"]
    assert isinstance(number, int) and number >= 1, f"DeploymentNumber was {number!r}"
    deadline = time.monotonic() + 120
    while True:
        state = appconfig.get_deployment(ApplicationId=app_id, EnvironmentId=env_id,
                                         DeploymentNumber=number)["State"]
        if state == "COMPLETE":
            break
        assert time.monotonic() < deadline, f"deployment still {state!r} after 120 s"
        time.sleep(2)

    profile = cx.create_profile(
        name=stem, tags=tag,
        extensionDefaults={"interfaceDefaults": {"http": {"authentication": {"none": True}}}})
    profile_id = profile["id"]
    assert re.fullmatch(r"[a-z0-9]{10,63}", profile_id), f"profile id has {len(profile_id)} chars"
    ctx.on_cleanup(_teardown(lambda: cx.delete_profile(identifier=profile_id),
                             "ResourceNotFoundException"))
    entry = cx.create_profile_entry(
        profileIdentifier=profile_id, extensionIdentifier="aws:appconfig",
        versionPolicy={"updateStrategy": "AUTOMATIC", "versionSelector": "1.x.x"},
        approve=["appconfigdata"], tags=tag)
    assert entry["extensionId"] == "aws:appconfig", f"entry binds {entry.get('extensionId')!r}"

    role_name = stem + "-fn"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role_name}", "role Arn has another form"
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    basic = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=role_name, PolicyArn=basic)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=basic),
                             "NoSuchEntity"))
    config_arn = (f"arn:aws:appconfig:{ctx.region}:{ctx.account}:application/{app_id}"
                  f"/environment/{env_id}/configuration/{prof_id}")
    inline = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "cloudextensions:SyncState", "Resource": "*"},
        {"Effect": "Allow", "Action": ["appconfig:StartConfigurationSession",
                                       "appconfig:GetLatestConfiguration"],
         "Resource": config_arn}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="flag-reads",
                        PolicyDocument=json.dumps(inline))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=role_name, PolicyName="flag-reads"), "NoSuchEntity"))

    layer_arn = ssm.get_parameter(Name=_LAYER_PARAMETER)["Parameter"]["Value"]
    assert re.fullmatch(rf"arn:aws:lambda:{ctx.region}:\d{{12}}:layer:[A-Za-z0-9_-]+:\d+", layer_arn), (
        f"the public layer parameter holds {layer_arn!r}, not a layer version ARN in {ctx.region}")
    fn = stem + "-fn"
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    # fixed-wait: a new role's trust and inline policy expose no readiness signal; the retry follows.
    time.sleep(10)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=60, MemorySize=256,
                Layers=[layer_arn], Tags=tag,
                Environment={"Variables": {"AWS_CLOUDEXTENSIONS_PROFILE": stem}})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    flag = {"application": stem, "environment": "live", "configuration": "flags", "flag": _FLAG}
    get = {"operation": "GetFlag"}
    first = _invoke(lam, fn, [{**get, "params": flag}])[0]

    assert first["status"] == 200 and first["body"] == {"enabled": False, "variant": "base"}, (
        f"GetFlag with no context answered {first!r}, expected the disabled default variant")

    hundred = {f"k{n:02d}": "off" for n in range(99)} | {"k99": "on"}
    long_value = "mark" + "v" * 1020
    requests = [{**get, "params": {**flag, "context": c}} for c in (
        hundred,
        hundred | {"k100": "on"},
        {"note": long_value},
        {"note": long_value + "v"},
    )] + [{**get, "params": flag}]
    answers = _invoke(lam, fn, requests)
    assert len(answers) == len(requests), f"{len(answers)} answers for {len(requests)} requests"
    at_hundred, over_hundred, at_1024, over_1024, after = answers

    # The rule reads the 100th entry and the 1024-character value: both reached the evaluation.
    assert (at_hundred["status"], at_hundred["body"]) == (
        200, {"enabled": True, "variant": "hundredth"}), (
        f"a 100-entry context answered {at_hundred!r}, expected variant 'hundredth'")
    assert (at_1024["status"], at_1024["body"]) == (
        200, {"enabled": True, "variant": "longvalue"}), (
        f"a 1024-character context value answered {at_1024!r}, expected variant 'longvalue'")

    for answer, field, limit, what in ((over_hundred, "context", 100, "101 entries"),
                                       (over_1024, "context[note]", 1024, "a 1025-character value")):
        body = answer["body"] or {}
        got = (answer["status"], answer["errortype"], body.get("__type"), body.get("reason"),
               body.get("message"))
        assert got == (400, "ValidationException", "ValidationException", "FIELD_VALIDATION_FAILED",
                       f"1 validation error: {field} length must be at most {limit}"), (
            f"a context of {what} answered {got!r}")
        assert body.get("errors") == [{"fieldConstraint": {
            "field": field, "constraint": {"length": {"max": limit, "tested": limit + 1}}}}], (
            f"a context of {what} reported {body.get('errors')!r}")

    assert (after["status"], after["body"]) == (200, {"enabled": False, "variant": "base"}), (
        f"GetFlag with no context after the refusals answered {after!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
