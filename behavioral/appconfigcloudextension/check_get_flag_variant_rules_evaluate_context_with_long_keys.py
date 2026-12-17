"""get-flag-variant-rules-evaluate-context-with-long-keys."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'get-flag-variant-rules-evaluate-context-with-long-keys'
GROUP = 'flag-context'
SERVICES = ['appconfigcloudextension']

_LAYER_PARAMETER = "/aws/service/aws-cloudextensions/lambda-layer-x86_64"
# A context key at the modelled 1024-character maximum.
_KEY_1024 = "c" * 1024

_HANDLER = '''
import json
import urllib.error
import urllib.request

URL = "http://localhost:5333/appconfig/"


def handler(event, context):
    results = []
    for call in event["calls"]:
        request = urllib.request.Request(
            URL,
            data=json.dumps(call["body"]).encode(),
            method="POST",
            headers={
                "X-Amz-Target": "AppConfig." + call["op"],
                "Content-Type": "application/x-amz-json-1.1",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                raw = response.read()
                status, headers = response.status, response.headers
        except urllib.error.HTTPError as error:
            raw = error.read()
            status, headers = error.code, error.headers
        except urllib.error.URLError as error:
            results.append({"status": None, "type": None, "body": str(error.reason)})
            continue
        results.append({
            "status": status,
            "type": headers.get("X-Amzn-Errortype"),
            "body": json.loads(raw) if raw else None,
        })
    return results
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
                    budget_s: float = 120.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _flag_document() -> str:
    """One flag with a gold variant chosen by rule and a disabled default variant."""
    flags = {"checkout": {"name": "checkout",
                          "attributes": {"discount": {"constraints": {"type": "number"}}}}}
    values = {"checkout": {"_variants": [
        {"name": "gold", "enabled": True, "rule": '(eq $tier "gold")',
         "attributeValues": {"discount": 15}},
        {"name": "standard", "enabled": False, "attributeValues": {"discount": 0}},
    ]}}
    return json.dumps({"version": "1", "flags": flags, "values": values})


def _handler_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _deploy_flags(ctx, appconfig, name: str, tag: dict) -> tuple[str, str, str]:
    """Create an application, environment and flag profile, and deploy the flags at once."""
    app_id = appconfig.create_application(Name=name, Tags=tag)["Id"]
    ctx.on_cleanup(_teardown(lambda: appconfig.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{4,7}", app_id), f"application id has shape {app_id!r}"

    profile_id = appconfig.create_configuration_profile(
        ApplicationId=app_id, Name="flags", LocationUri="hosted",
        Type="AWS.AppConfig.FeatureFlags", Tags=tag,
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_configuration_profile(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{4,7}", profile_id), f"profile id has shape {profile_id!r}"

    version = appconfig.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=profile_id,
        Content=_flag_document().encode(), ContentType="application/json",
    )["VersionNumber"]
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=profile_id, VersionNumber=version),
        "ResourceNotFoundException"))
    assert version == 1, f"the first hosted version is numbered {version!r}"

    env_id = appconfig.create_environment(ApplicationId=app_id, Name="live", Tags=tag)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_environment(
            ApplicationId=app_id, EnvironmentId=env_id, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{4,7}", env_id), f"environment id has shape {env_id!r}"

    strategy_id = appconfig.create_deployment_strategy(
        Name=name, DeploymentDurationInMinutes=0, FinalBakeTimeInMinutes=0,
        GrowthFactor=100, ReplicateTo="NONE", Tags=tag,
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_deployment_strategy(DeploymentStrategyId=strategy_id),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{4,7}", strategy_id), f"strategy id has shape {strategy_id!r}"

    number = appconfig.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy_id,
        ConfigurationProfileId=profile_id, ConfigurationVersion=str(version), Tags=tag,
    )["DeploymentNumber"]
    deadline = time.monotonic() + 180
    while True:
        state = appconfig.get_deployment(
            ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)["State"]
        if state == "COMPLETE":
            break
        assert state not in ("ROLLED_BACK", "REVERTED"), f"the deployment ended {state!r}"
        assert time.monotonic() < deadline, f"the deployment is still {state!r} after 180 s"
        time.sleep(2)
    return app_id, env_id, profile_id


def _create_role(ctx, iam, name: str, app_arn: str, log_group_arn: str) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", role_arn), (
        f"role ARN has shape {role_arn!r}")
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                           "logs:PutLogEvents"],
             "Resource": [log_group_arn, f"{log_group_arn}:*"]},
            # The runtime reads its profile with this action, which takes no resource.
            {"Effect": "Allow", "Action": "cloudextensions:SyncState", "Resource": "*"},
            {"Effect": "Allow",
             "Action": ["appconfig:StartConfigurationSession", "appconfig:GetLatestConfiguration"],
             "Resource": f"{app_arn}/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="runtime", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="runtime"),
                             "NoSuchEntity"))
    return role_arn


def _create_extension_profile(ctx, cx, name: str) -> str:
    """A profile whose local endpoint takes unsigned calls, with the AppConfig extension added."""
    profile = cx.create_profile(
        name=name,
        extensionDefaults={"interfaceDefaults": {"http": {"authentication": {"none": True}}}},
        tags={"sim2real": CHECK},
    )
    profile_id = profile["id"]
    ctx.on_cleanup(_teardown(lambda: cx.delete_profile(identifier=profile_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10,63}", profile_id), f"profile id has shape {profile_id!r}"
    assert profile["name"] == name, f"profile name came back {profile['name']!r}"

    entry = cx.create_profile_entry(
        profileIdentifier=profile_id, extensionIdentifier="aws:appconfig",
        versionPolicy={"updateStrategy": "AUTOMATIC", "versionSelector": "1.x.x"},
        approve=["appconfigdata"], tags={"sim2real": CHECK},
    )
    entry_id = entry["id"]
    ctx.on_cleanup(_teardown(
        lambda: cx.delete_profile_entry(profileIdentifier=profile_id, identifier=entry_id),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10,63}", entry_id), f"entry id has shape {entry_id!r}"
    assert entry["extensionId"] == "aws:appconfig", f"entry binds {entry['extensionId']!r}"
    return profile_id


def _create_function(ctx, lam, name: str, role_arn: str, layer_arn: str, profile: str) -> None:
    code = _handler_zip()
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Architectures=["x86_64"],
                Handler="index.handler", Role=role_arn, Code={"ZipFile": code},
                Layers=[layer_arn], Timeout=60, MemorySize=256,
                Environment={"Variables": {"AWS_CLOUDEXTENSIONS_PROFILE": profile}},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A role created moments ago is not yet assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:lambda:{ctx.region}:{ctx.account}:function:{name}", arn), (
        f"function ARN has shape {arn!r}")
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _invoke(lam, name: str, calls: list) -> list:
    response = lam.invoke(FunctionName=name, Payload=json.dumps({"calls": calls}).encode())
    payload = json.loads(response["Payload"].read())
    assert "FunctionError" not in response, f"the function failed: {payload!r}"
    assert isinstance(payload, list) and len(payload) == len(calls), (
        f"the function returned {payload!r} for {len(calls)} calls")
    return payload


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GetFlag serves the variant whose rule matches the context, else the default variant,
    and evaluates a context that also holds a 1024-character key the same way.
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/cloud-extensions-ext-appconfig-http-examples.html
    """
    appconfig = ctx.client("appconfig")
    cx = ctx.client("cloudextensions")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-cxc-")
    tag = {"sim2real": CHECK}

    layer_arn = ssm.get_parameter(Name=_LAYER_PARAMETER)["Parameter"]["Value"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:lambda:{ctx.region}:\d{{12}}:layer:[A-Za-z0-9_-]+:\d+",
                        layer_arn), f"the public layer parameter holds {layer_arn!r}"

    # The partition of every ARN this check builds is the one AWS returned for the layer.
    partition = layer_arn.split(":")[1]
    app_id, env_id, profile_id = _deploy_flags(ctx, appconfig, name, tag)
    app_arn = f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:application/{app_id}"
    log_group = f"/aws/lambda/{name}"
    log_group_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{log_group}"
    role_arn = _create_role(ctx, iam, name, app_arn, log_group_arn)
    cx_profile = _create_extension_profile(ctx, cx, name)
    ctx.on_cleanup(lambda: _reap_log_group(logs, log_group))
    _create_function(ctx, lam, name, role_arn, layer_arn, cx_profile)

    def get_flag(context: dict | None) -> dict:
        body = {"application": app_id, "environment": env_id, "configuration": profile_id,
                "flag": "checkout"}
        if context is not None:
            body["context"] = context
        return {"op": "GetFlag", "body": body}

    contexts = {
        "none": None,
        "gold": {"tier": "gold"},
        "silver": {"tier": "silver"},
        "gold-key-1024": {"tier": "gold", _KEY_1024: "on"},
        "silver-key-1024": {"tier": "silver", _KEY_1024: "on"},
    }
    got = dict(zip(contexts, _invoke(lam, name, [get_flag(c) for c in contexts.values()])))

    # A disabled variant is served without its attribute values.
    standard = {"status": 200, "type": None, "body": {"enabled": False, "variant": "standard"}}
    gold = {"status": 200, "type": None, "body": {
        "enabled": True, "variant": "gold", "attributes": {"discount": {"number": 15}}}}
    assert got["none"] == standard, f"GetFlag without context returned {got['none']!r}"
    assert got["silver"] == standard, (
        f"GetFlag with a context no rule matches returned {got['silver']!r}")
    assert got["gold"] == gold, f"GetFlag with tier gold returned {got['gold']!r}"
    assert got["gold-key-1024"] == gold, (
        f"GetFlag with a 1024-character context key returned {got['gold-key-1024']!r}")
    assert got["silver-key-1024"] == standard, (
        f"GetFlag with a 1024-character key and no matching rule returned {got['silver-key-1024']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
