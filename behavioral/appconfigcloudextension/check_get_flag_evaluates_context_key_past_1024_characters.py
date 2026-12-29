"""get-flag-evaluates-context-key-past-1024-characters."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-flag-evaluates-context-key-past-1024-characters"
GROUP = "evaluation"
SERVICES = ["appconfigcloudextension"]

_LAYER_PARAM = "/aws/service/aws-cloudextensions/lambda-layer-x86_64"
_SHORT_ID = r"[a-z0-9]{4,7}"
_FLAG = "rollout"
# The rule of the "wide" variant reads a context key 1025 characters long.
_WIDE_KEY = "w" * 1025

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
    """One flag: 'wide' when the long key is "on", 'premium' for tier gold, else 'baseline'."""
    doc = {
        "version": "1",
        "flags": {_FLAG: {"name": "rollout"}},
        "values": {_FLAG: {"_variants": [
            {"name": "wide", "enabled": True, "rule": f'(eq ${_WIDE_KEY} "on")'},
            {"name": "premium", "enabled": True, "rule": '(eq $tier "gold")'},
            {"name": "baseline", "enabled": False},
        ]}},
    }
    return json.dumps(doc).encode()


def _relay_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("relay.py", _RELAY)
    return buf.getvalue()


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GetFlag accepts context keys of 1024, 1025 and 2048 characters, and a variant rule reading
    a 1025-character key selects its variant when that key is in the context.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/cloud-extensions-ext-appconfig-http-examples.html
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

    # The flags, hosted and deployed at once to one environment.
    app = appconfig.create_application(Name=name, Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(lambda a=app: appconfig.delete_application(ApplicationId=a),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_SHORT_ID, app), f"application id {app!r}"
    prof = appconfig.create_configuration_profile(
        ApplicationId=app, Name="toggles", LocationUri="hosted",
        Type="AWS.AppConfig.FeatureFlags", Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(
        lambda a=app, p=prof: appconfig.delete_configuration_profile(
            ApplicationId=a, ConfigurationProfileId=p, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert re.fullmatch(_SHORT_ID, prof), f"configuration profile id {prof!r}"
    hosted = appconfig.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=prof, Content=_flags_json(),
        ContentType="application/json")["VersionNumber"]
    ctx.on_cleanup(_teardown(
        lambda a=app, p=prof, v=hosted: appconfig.delete_hosted_configuration_version(
            ApplicationId=a, ConfigurationProfileId=p, VersionNumber=v),
        "ResourceNotFoundException"))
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
    deployment = appconfig.start_deployment(
        ApplicationId=app, EnvironmentId=env, DeploymentStrategyId=strategy,
        ConfigurationProfileId=prof, ConfigurationVersion=str(hosted), Tags=mark,
    )["DeploymentNumber"]
    until = time.monotonic() + min(240.0, ctx.time_left() or 240.0)
    while True:
        state = appconfig.get_deployment(
            ApplicationId=app, EnvironmentId=env, DeploymentNumber=deployment)["State"]
        if state == "COMPLETE":
            break
        assert state not in ("ROLLED_BACK", "REVERTED"), f"the deployment ended {state!r}"
        assert time.monotonic() < until, f"the deployment is still {state!r}"
        time.sleep(2)

    # The function's role reads only this one deployed profile and has no CloudWatch Logs
    # access, so no log group is ever created for it, not even after deletion.
    group = f"/aws/lambda/{name}"
    target = (f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:application/{app}"
              f"/environment/{env}/configuration/{prof}")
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
             "Resource": target},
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

    base = {"application": app, "environment": env, "configuration": prof, "flag": _FLAG}
    contexts = [
        None,
        {"tier": "gold", "k" * 1024: "x"},
        {"tier": "gold", "k" * 1025: "x"},
        {"tier": "gold", "k" * 2048: "x"},
        {"tier": "gold", _WIDE_KEY: "on"},
        {"tier": "gold", _WIDE_KEY: "off"},
    ]
    items = [{"op": "GetFlag", "body": base if c is None else {**base, "context": c}}
             for c in contexts]
    reply = lam.invoke(FunctionName=name, Payload=json.dumps({"items": items}).encode())
    answers = json.loads(reply["Payload"].read())
    assert "FunctionError" not in reply, f"the relay function failed: {answers!r}"
    assert isinstance(answers, list) and len(answers) == len(items), (
        f"{len(items)} requests answered with {answers!r}")
    plain, key_1024, key_1025, key_2048, wide_on, wide_off = answers

    def served(enabled: bool, variant: str) -> dict:
        return {"status": 200, "kind": None, "body": {"enabled": enabled, "variant": variant}}

    assert plain == served(False, "baseline"), f"GetFlag without context answered {plain!r}"
    for length, got in ((1024, key_1024), (1025, key_1025), (2048, key_2048)):
        assert got == served(True, "premium"), (
            f"GetFlag with tier gold beside a {length}-character key answered {got!r}")
    assert wide_on == served(True, "wide"), (
        f"GetFlag with the 1025-character key set to on answered {wide_on!r}")
    assert wide_off == served(True, "premium"), (
        f"GetFlag with the 1025-character key set to off answered {wide_off!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
