"""get-flag-for-undefined-key-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-flag-for-undefined-key-rejected"
GROUP = "feature-flags"
SERVICES = ["appconfigcloudextension"]

_RUNTIME_LAYER = "/aws/service/aws-cloudextensions/lambda-layer-x86_64"

# Each entry of the event is one extension request; the function returns what the extension
# answered on the wire (status, headers, body) without interpreting it.
_FUNCTION_SOURCE = '''
import json
import urllib.error
import urllib.request


def handler(event, context):
    replies = []
    for item in event["requests"]:
        request = urllib.request.Request(
            "http://localhost:5333/appconfig/",
            data=json.dumps(item["body"]).encode(),
            method="POST",
            headers={"Content-Type": "application/x-amz-json-1.1",
                     "X-Amz-Target": "AppConfig." + item["target"]},
        )
        try:
            with urllib.request.urlopen(request, timeout=40) as answer:
                status, headers, text = answer.status, dict(answer.headers), answer.read()
        except urllib.error.HTTPError as refusal:
            status, headers, text = refusal.code, dict(refusal.headers), refusal.read()
        replies.append({"status": status, "headers": headers, "body": text.decode()})
    return replies
'''

_FLAG = "checkout"
_UNDEFINED = "checkoutv2"


def _flags_document() -> dict:
    """One multi-variant flag: a rule-selected variant above a disabled default variant."""
    return {
        "version": "1",
        "flags": {_FLAG: {"name": "Checkout", "attributes": {
            "lane": {"constraints": {"type": "string"}},
            "limit": {"constraints": {"type": "number"}},
        }}},
        "values": {_FLAG: {"_variants": [
            {"name": "gold-lane", "rule": '(eq $tier "gold")', "enabled": True,
             "attributeValues": {"lane": "express", "limit": 40}},
            {"name": "baseline", "enabled": False,
             "attributeValues": {"lane": "standard", "limit": 5}},
        ]}},
    }


def _gone_ok(undo, *missing: str):
    """Run ``undo`` as a cleanup; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _drain_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Delete ``name`` until three reads in a row find no such group; raise past the budget."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(2)


def _package(source: str) -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("index.py", source)
    return data.getvalue()


def _deployed(ac, app_id: str, env_id: str, number: int, wait_s: float) -> str:
    """The deployment's state once it stops progressing."""
    stop = time.monotonic() + wait_s
    while True:
        state = ac.get_deployment(
            ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number
        )["State"]
        if state not in ("BAKING", "VALIDATING", "DEPLOYING", "ROLLING_BACK", "REVERTING"):
            return state
        if time.monotonic() > stop:
            raise AssertionError(f"deployment {number} still {state!r} after {wait_s:.0f}s")
        time.sleep(2)


def _new_function(lam, spec: dict) -> None:
    """CreateFunction, retried (at most 10 times) while Lambda cannot yet assume the new role."""
    for attempt in range(1, 11):
        try:
            lam.create_function(**spec)
            return
        except ClientError as exc:
            error = exc.response["Error"]
            retry = error["Code"] == "InvalidParameterValueException" and "assume" in error["Message"]
            if not retry or attempt == 10:
                raise
            time.sleep(min(2 ** attempt, 10))


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GetFlag evaluates a deployed flag's variant rules against the request context, and refuses
    a flag key that the same deployed feature flag profile does not define.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/cloud-extensions-ext-appconfig-using.html
    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-multi-variant-feature-flags-procedures.html
    """
    ac = ctx.client("appconfig")
    cx = ctx.client("cloudextensions")
    iam = ctx.client("iam")
    lam = ctx.client("lambda", config=Config(read_timeout=120, retries={"max_attempts": 1}))
    logs = ctx.client("logs")
    account = ctx.client("sts").get_caller_identity()["Account"]
    label = {"sim2real": CHECK}

    instant = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-cxgf-ds-"), DeploymentDurationInMinutes=0,
        FinalBakeTimeInMinutes=0, GrowthFactor=100, ReplicateTo="NONE", Tags=label,
    )["Id"]
    ctx.on_cleanup(_gone_ok(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=instant),
                            "ResourceNotFoundException"))
    app = ac.create_application(Name=ctx.unique_name("sim2real-cxgf-app-"), Tags=label)
    ctx.on_cleanup(_gone_ok(lambda: ac.delete_application(ApplicationId=app["Id"]),
                            "ResourceNotFoundException"))
    env = ac.create_environment(
        ApplicationId=app["Id"], Name=ctx.unique_name("sim2real-cxgf-env-"), Tags=label)
    ctx.on_cleanup(_gone_ok(
        lambda: ac.delete_environment(ApplicationId=app["Id"], EnvironmentId=env["Id"],
                                      DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    flags = ac.create_configuration_profile(
        ApplicationId=app["Id"], Name=ctx.unique_name("sim2real-cxgf-ff-"), LocationUri="hosted",
        Type="AWS.AppConfig.FeatureFlags", Tags=label,
    )
    ctx.on_cleanup(_gone_ok(
        lambda: ac.delete_configuration_profile(ApplicationId=app["Id"],
                                                ConfigurationProfileId=flags["Id"],
                                                DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    hosted = ac.create_hosted_configuration_version(
        ApplicationId=app["Id"], ConfigurationProfileId=flags["Id"],
        Content=json.dumps(_flags_document()).encode(), ContentType="application/json",
    )["VersionNumber"]
    ctx.on_cleanup(_gone_ok(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app["Id"], ConfigurationProfileId=flags["Id"], VersionNumber=hosted),
        "ResourceNotFoundException"))
    started = ac.start_deployment(
        ApplicationId=app["Id"], EnvironmentId=env["Id"], DeploymentStrategyId=instant,
        ConfigurationProfileId=flags["Id"], ConfigurationVersion=str(hosted), Tags=label,
    )["DeploymentNumber"]
    left = ctx.time_left()
    state = _deployed(ac, app["Id"], env["Id"], started,
                      300 if left is None else max(30, min(300, left - 90)))
    assert state == "COMPLETE", f"the flag deployment ended {state!r}, not 'COMPLETE'"

    profile_name = ctx.unique_name("sim2real-cxgf-")
    profile = cx.create_profile(
        name=profile_name, tags=label,
        extensionDefaults={"interfaceDefaults": {"http": {"authentication": {"none": True}}}},
    )["id"]
    ctx.on_cleanup(_gone_ok(lambda: cx.delete_profile(identifier=profile),
                            "ResourceNotFoundException"))
    binding = cx.create_profile_entry(
        profileIdentifier=profile, extensionIdentifier="aws:appconfig", approve=["appconfigdata"],
        versionPolicy={"updateStrategy": "AUTOMATIC", "versionSelector": "1.x.x"}, tags=label,
    )["id"]
    ctx.on_cleanup(_gone_ok(
        lambda: cx.delete_profile_entry(profileIdentifier=profile, identifier=binding),
        "ResourceNotFoundException"))

    role_name = ctx.unique_name("sim2real-cxgf-role-")
    role_arn = iam.create_role(
        RoleName=role_name, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    function = ctx.unique_name("sim2real-cxgf-fn-")
    logs_arn = f"arn:aws:logs:{ctx.region}:{account}:log-group:/aws/lambda/{function}"
    iam.put_role_policy(RoleName=role_name, PolicyName="extension-runtime",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
                            {"Effect": "Allow", "Action": "cloudextensions:SyncState",
                             "Resource": "*"},
                            {"Effect": "Allow",
                             "Action": ["appconfig:StartConfigurationSession",
                                        "appconfig:GetLatestConfiguration"],
                             "Resource": f"arn:aws:appconfig:{ctx.region}:{account}:"
                                         f"application/{app['Id']}/*"},
                            {"Effect": "Allow",
                             "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                             "Resource": [logs_arn, f"{logs_arn}:*"]}]}))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="extension-runtime"),
        "NoSuchEntity"))

    layer_arn = ctx.client("ssm").get_parameter(Name=_RUNTIME_LAYER)["Parameter"]["Value"]
    # The check owns the log group and the role cannot create one, so a late flush cannot
    # bring it back once it is deleted.
    logs.create_log_group(logGroupName=f"/aws/lambda/{function}", tags=label)
    ctx.on_cleanup(lambda: _drain_log_group(logs, f"/aws/lambda/{function}"))
    _new_function(lam, {
        "FunctionName": function, "Runtime": "python3.13", "Handler": "index.handler",
        "Role": role_arn, "Code": {"ZipFile": _package(_FUNCTION_SOURCE)}, "Timeout": 90,
        "MemorySize": 256, "Architectures": ["x86_64"], "Layers": [layer_arn],
        "Environment": {"Variables": {"AWS_CLOUDEXTENSIONS_PROFILE": profile_name}},
        "Tags": {"sim2real": CHECK},
    })
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=function),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=function, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    where = {"application": app["Id"], "environment": env["Id"], "configuration": flags["Id"]}
    result = lam.invoke(FunctionName=function, Payload=json.dumps({"requests": [
        {"target": "GetFlag", "body": {**where, "flag": _FLAG}},
        {"target": "GetFlag", "body": {**where, "flag": _FLAG, "context": {"tier": "gold"}}},
        {"target": "GetFlag", "body": {**where, "flag": _UNDEFINED}},
        {"target": "GetFlag", "body": {**where, "flag": _FLAG, "context": {"tier": "silver"}}},
    ]}).encode())
    text = result["Payload"].read().decode()
    assert "FunctionError" not in result, f"the function failed: {text[:800]!r}"
    default, matched, undefined, unmatched = json.loads(text)

    assert matched["status"] == 200, f"GetFlag with a matching context answered {matched!r}"
    assert json.loads(matched["body"]) == {
        "enabled": True, "variant": "gold-lane",
        "attributes": {"lane": {"string": "express"}, "limit": {"number": 40}},
    }, f"the rule-matched variant was served as {matched['body']!r}"
    for name, reply in (("no context", default), ("a non-matching context", unmatched)):
        assert reply["status"] == 200, f"GetFlag with {name} answered {reply!r}"
        assert json.loads(reply["body"]) == {"enabled": False, "variant": "baseline"}, (
            f"GetFlag with {name} served {reply['body']!r}, not the disabled default variant")

    assert undefined["status"] == 400, f"GetFlag for an undefined key answered {undefined!r}"
    assert undefined["headers"].get("X-Amzn-Errortype") == "ValidationException", (
        f"error type header was {undefined['headers'].get('X-Amzn-Errortype')!r}")
    refusal = json.loads(undefined["body"])
    assert refusal.get("__type") == "ValidationException", f"__type {refusal.get('__type')!r}"
    # The run's configuration identifier is replaced by a token, so the rest is graded exactly.
    message = refusal.get("message", "").replace(flags["Id"], "<configuration>")
    assert message == f"flag '{_UNDEFINED}' not found in configuration '<configuration>'", (
        f"the refusal message was {message!r}")
    assert refusal.get("reason") == "FIELD_VALIDATION_FAILED", f"reason {refusal.get('reason')!r}"
    assert refusal.get("errors") == [{"semanticError": {
        "problem": "FLAG_NOT_FOUND", "item": "flag", "value": _UNDEFINED}}], (
        f"the refusal listed {refusal.get('errors')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
