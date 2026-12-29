"""get-flag-of-freeform-profile-rejected."""
from __future__ import annotations

import base64
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-flag-of-freeform-profile-rejected"
GROUP = "profile-types"
SERVICES = ["appconfigcloudextension"]

_LAYER_PARAM = "/aws/service/aws-cloudextensions/lambda-layer-x86_64"
_SHORT_ID = r"[a-z0-9]{4,7}"
_FLAG = "rollout"

# Lambda code: posts every request of the event to the extension on localhost and returns
# each answer's status, error-type header and decoded body, in order.
_RELAY = '''
import json
import time
import urllib.error
import urllib.request

LOCAL = "http://localhost:5333/appconfig/"


def send(op, body):
    req = urllib.request.Request(
        LOCAL, data=json.dumps(body).encode(), method="POST",
        headers={"X-Amz-Target": "AppConfig." + op,
                 "Content-Type": "application/x-amz-json-1.1"})
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return resp.status, resp.headers.get("X-Amzn-Errortype"), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.headers.get("X-Amzn-Errortype"), err.read()


def handler(event, context):
    out = []
    for item in event["items"]:
        for wait in (0.5, 1, 2, 2, 2, 0):
            status, kind, raw = send(item["op"], item["body"])
            parsed = json.loads(raw) if raw else None
            loading = status == 503 and (parsed or {}).get("reason") == "EXTENSION_LOADING"
            if not loading or not wait:
                break
            time.sleep(wait)
        out.append({"status": status, "kind": kind, "body": parsed})
    return out
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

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
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads")
            time.sleep(interval_s)


def _flags_json() -> bytes:
    """One flag: an enabled 'premium' variant for tier gold, else a disabled 'baseline'."""
    doc = {
        "version": "1",
        "flags": {_FLAG: {"name": "rollout"}},
        "values": {_FLAG: {"_variants": [
            {"name": "premium", "enabled": True, "rule": '(eq $tier "gold")'},
            {"name": "baseline", "enabled": False},
        ]}},
    }
    return json.dumps(doc).encode()


def _deploy(ctx, appconfig, app: str, env: str, strategy: str, label: str, kind: str) -> str:
    """A hosted profile of ``kind`` holding the flag document, deployed to ``env``; its id."""
    mark = {"sim2real": CHECK}
    prof = appconfig.create_configuration_profile(
        ApplicationId=app, Name=label, LocationUri="hosted", Type=kind, Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(
        lambda a=app, p=prof: appconfig.delete_configuration_profile(
            ApplicationId=a, ConfigurationProfileId=p, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert re.fullmatch(_SHORT_ID, prof), f"{label} profile id {prof!r}"
    hosted = appconfig.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=prof, Content=_flags_json(),
        ContentType="application/json")["VersionNumber"]
    ctx.on_cleanup(_teardown(
        lambda a=app, p=prof, v=hosted: appconfig.delete_hosted_configuration_version(
            ApplicationId=a, ConfigurationProfileId=p, VersionNumber=v),
        "ResourceNotFoundException"))
    number = appconfig.start_deployment(
        ApplicationId=app, EnvironmentId=env, DeploymentStrategyId=strategy,
        ConfigurationProfileId=prof, ConfigurationVersion=str(hosted), Tags=mark,
    )["DeploymentNumber"]
    until = time.monotonic() + min(240.0, ctx.time_left() or 240.0)
    while True:
        state = appconfig.get_deployment(
            ApplicationId=app, EnvironmentId=env, DeploymentNumber=number)["State"]
        if state == "COMPLETE":
            return prof
        assert state not in ("ROLLED_BACK", "REVERTED"), f"the {label} deployment ended {state!r}"
        assert time.monotonic() < until, f"the {label} deployment is still {state!r}"
        time.sleep(2)


def _relay_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("relay.py", _RELAY)
    return buf.getvalue()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GetFlag refuses a freeform profile holding a flag document with a 400 ValidationException
    whose semantic error is FLAG_UNREADABLE, while GetConfiguration serves that profile's bytes
    and GetFlag serves the same flag from a feature flag profile.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/cloud-extensions-ext-appconfig-errors.html
    """
    appconfig = ctx.client("appconfig")
    cx = ctx.client("cloudextensions")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-cxk-")
    mark = {"sim2real": CHECK}

    layer = ssm.get_parameter(Name=_LAYER_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:lambda:{ctx.region}:\d{{12}}:layer:[\w-]+:\d+", layer), (
        f"the layer parameter holds {layer!r}")
    partition = layer.split(":")[1]

    # One environment serving two profiles of the same flag document: one typed as feature
    # flags, one freeform.
    app = appconfig.create_application(Name=name, Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(lambda a=app: appconfig.delete_application(ApplicationId=a),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_SHORT_ID, app), f"application id {app!r}"
    env = appconfig.create_environment(ApplicationId=app, Name="prod", Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(
        lambda a=app, e=env: appconfig.delete_environment(
            ApplicationId=a, EnvironmentId=e, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert re.fullmatch(_SHORT_ID, env), f"environment id {env!r}"
    strategy = appconfig.create_deployment_strategy(
        Name=name, DeploymentDurationInMinutes=0, FinalBakeTimeInMinutes=0, GrowthFactor=100,
        ReplicateTo="NONE", Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(
        lambda s=strategy: appconfig.delete_deployment_strategy(DeploymentStrategyId=s),
        "ResourceNotFoundException"))
    toggles = _deploy(ctx, appconfig, app, env, strategy, "toggles", "AWS.AppConfig.FeatureFlags")
    settings = _deploy(ctx, appconfig, app, env, strategy, "settings", "AWS.Freeform")

    # The function's role reads only the two deployed profiles and has no CloudWatch Logs
    # access, so no log group is ever created for it, not even by a flush after deletion.
    group = f"/aws/lambda/{name}"
    env_arn = f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:application/{app}/environment/{env}"
    targets = [f"{env_arn}/configuration/{p}" for p in (toggles, settings)]
    role = iam.create_role(
        RoleName=name, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="reader", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "cloudextensions:SyncState", "Resource": "*"},
            {"Effect": "Allow",
             "Action": ["appconfig:StartConfigurationSession", "appconfig:GetLatestConfiguration"],
             "Resource": targets},
        ]}))
    ctx.on_cleanup(_teardown(
        lambda r=name: iam.delete_role_policy(RoleName=r, PolicyName="reader"), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(name)}", role), (
        f"role ARN {role!r}")

    # The runtime profile: the AppConfig extension, answering unsigned local requests.
    runtime = cx.create_profile(
        name=name, tags=mark,
        extensionDefaults={"interfaceDefaults": {"http": {"authentication": {"none": True}}}})["id"]
    ctx.on_cleanup(_teardown(lambda i=runtime: cx.delete_profile(identifier=i),
                             "ResourceNotFoundException"))
    entry = cx.create_profile_entry(
        profileIdentifier=runtime, extensionIdentifier="aws:appconfig", approve=["appconfigdata"],
        versionPolicy={"updateStrategy": "AUTOMATIC", "versionSelector": "1.x.x"}, tags=mark)["id"]
    ctx.on_cleanup(_teardown(
        lambda i=runtime, e=entry: cx.delete_profile_entry(profileIdentifier=i, identifier=e),
        "ResourceNotFoundException"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    code = _relay_zip()
    fn_arn = None
    for attempt in range(8):
        try:
            fn_arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Architectures=["x86_64"],
                Handler="relay.handler", Role=role, Code={"ZipFile": code}, Layers=[layer],
                Timeout=90, MemorySize=256, Tags=mark,
                Environment={"Variables": {"AWS_CLOUDEXTENSIONS_PROFILE": runtime}},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # Lambda refuses a role it cannot assume yet with this code; the role is new.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(2 + 2 * attempt)
    ctx.on_cleanup(_teardown(lambda f=name: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))
    assert fn_arn and fn_arn.endswith(f":function:{name}"), f"function ARN {fn_arn!r}"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    where = {"application": app, "environment": env}
    flag_of = {"flag": _FLAG}
    items = [
        {"op": "GetFlag", "body": {**where, "configuration": toggles, **flag_of}},
        {"op": "GetConfiguration", "body": {**where, "configuration": settings}},
        {"op": "GetFlag", "body": {**where, "configuration": settings, **flag_of}},
        {"op": "GetFlag", "body": {**where, "configuration": toggles, **flag_of,
                                   "context": {"tier": "gold"}}},
    ]
    reply = lam.invoke(FunctionName=name, Payload=json.dumps({"items": items}).encode())
    answers = json.loads(reply["Payload"].read())
    assert "FunctionError" not in reply, f"the relay function failed: {answers!r}"
    assert isinstance(answers, list) and len(answers) == len(items), (
        f"{len(items)} requests answered with {answers!r}")
    from_flags, freeform, refused, after = answers

    assert from_flags == {"status": 200, "kind": None,
                          "body": {"enabled": False, "variant": "baseline"}}, (
        f"GetFlag from the feature flag profile answered {from_flags!r}")
    body = freeform["body"] or {}
    assert (freeform["status"], freeform["kind"]) == (200, None), (
        f"GetConfiguration of the freeform profile answered {freeform!r}")
    assert base64.b64decode(body.get("content", "")) == _flags_json(), (
        f"GetConfiguration of the freeform profile served {body.get('content')!r}")
    assert body.get("contentType") == "application/json", (
        f"GetConfiguration served content type {body.get('contentType')!r}")

    expected = {
        "status": 400,
        "kind": "ValidationException",
        "body": {
            "__type": "ValidationException",
            "message": (f"unable to read flag '{_FLAG}' from configuration '{settings}'; use a "
                        "configuration type that supports flags (e.g. AWS.AppConfig.FeatureFlags)"),
            "reason": "FIELD_VALIDATION_FAILED",
            "errors": [{"semanticError": {
                "problem": "FLAG_UNREADABLE", "item": "flag", "value": _FLAG}}],
        },
    }
    assert refused == expected, f"GetFlag of the freeform profile answered {refused!r}"
    assert after == {"status": 200, "kind": None,
                     "body": {"enabled": True, "variant": "premium"}}, (
        f"GetFlag from the feature flag profile with tier gold answered {after!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
