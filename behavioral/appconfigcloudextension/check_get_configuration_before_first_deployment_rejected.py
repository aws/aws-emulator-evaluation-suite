"""get-configuration-before-first-deployment-rejected."""
from __future__ import annotations

import base64
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-configuration-before-first-deployment-rejected"
GROUP = "deployments"
SERVICES = ["appconfigcloudextension"]

_LAYER_PARAM = "/aws/service/aws-cloudextensions/lambda-layer-x86_64"
_SHORT_ID = r"[a-z0-9]{4,7}"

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


def _settings(ctx) -> bytes:
    """Freeform JSON carrying a value minted for this run."""
    return json.dumps({"build": ctx.unique_name("cfg-"), "retries": 3}).encode()


def _deploy(ctx, appconfig, app: str, env: str, strategy: str, prof: str, version: int) -> None:
    """Deploy ``version`` of ``prof`` to ``env`` and wait for the deployment to complete."""
    number = appconfig.start_deployment(
        ApplicationId=app, EnvironmentId=env, DeploymentStrategyId=strategy,
        ConfigurationProfileId=prof, ConfigurationVersion=str(version), Tags={"sim2real": CHECK},
    )["DeploymentNumber"]
    until = time.monotonic() + min(240.0, ctx.time_left() or 240.0)
    while True:
        state = appconfig.get_deployment(
            ApplicationId=app, EnvironmentId=env, DeploymentNumber=number)["State"]
        if state == "COMPLETE":
            return
        assert state not in ("ROLLED_BACK", "REVERTED"), f"the deployment ended {state!r}"
        assert time.monotonic() < until, f"the deployment is still {state!r}"
        time.sleep(2)


def _relay_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("relay.py", _RELAY)
    return buf.getvalue()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GetConfiguration refuses an environment no deployment has reached with a 400
    ValidationException whose semantic error is RESOURCE_NOT_FOUND for the Deployment, while a
    sibling environment serves the profile; once deployed there, the same request is served.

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

    # One freeform profile, deployed to the "live" environment and not yet to "idle".
    content = _settings(ctx)
    app = appconfig.create_application(Name=name, Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(lambda a=app: appconfig.delete_application(ApplicationId=a),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_SHORT_ID, app), f"application id {app!r}"
    envs = {}
    for label in ("live", "idle"):
        env = appconfig.create_environment(ApplicationId=app, Name=label, Tags=mark)["Id"]
        ctx.on_cleanup(_teardown(
            lambda a=app, e=env: appconfig.delete_environment(
                ApplicationId=a, EnvironmentId=e, DeletionProtectionCheck="BYPASS"),
            "ResourceNotFoundException"))
        assert re.fullmatch(_SHORT_ID, env), f"{label} environment id {env!r}"
        envs[label] = env
    prof = appconfig.create_configuration_profile(
        ApplicationId=app, Name="settings", LocationUri="hosted", Type="AWS.Freeform",
        Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(
        lambda a=app, p=prof: appconfig.delete_configuration_profile(
            ApplicationId=a, ConfigurationProfileId=p, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert re.fullmatch(_SHORT_ID, prof), f"profile id {prof!r}"
    hosted = appconfig.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=prof, Content=content,
        ContentType="application/json")["VersionNumber"]
    ctx.on_cleanup(_teardown(
        lambda a=app, p=prof, v=hosted: appconfig.delete_hosted_configuration_version(
            ApplicationId=a, ConfigurationProfileId=p, VersionNumber=v),
        "ResourceNotFoundException"))
    strategy = appconfig.create_deployment_strategy(
        Name=name, DeploymentDurationInMinutes=0, FinalBakeTimeInMinutes=0, GrowthFactor=100,
        ReplicateTo="NONE", Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(
        lambda s=strategy: appconfig.delete_deployment_strategy(DeploymentStrategyId=s),
        "ResourceNotFoundException"))
    _deploy(ctx, appconfig, app, envs["live"], strategy, prof, hosted)

    # The function's role reads only this profile in the two environments and has no
    # CloudWatch Logs access, so no log group is ever created for it, not even after deletion.
    group = f"/aws/lambda/{name}"
    app_arn = f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:application/{app}"
    targets = [f"{app_arn}/environment/{e}/configuration/{prof}" for e in envs.values()]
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

    def ask(*labels: str) -> list:
        items = [{"op": "GetConfiguration",
                  "body": {"application": app, "environment": envs[x], "configuration": prof}}
                 for x in labels]
        reply = lam.invoke(FunctionName=name, Payload=json.dumps({"items": items}).encode())
        answers = json.loads(reply["Payload"].read())
        assert "FunctionError" not in reply, f"the relay function failed: {answers!r}"
        assert isinstance(answers, list) and len(answers) == len(items), (
            f"{len(items)} requests answered with {answers!r}")
        return answers

    def assert_served(answer: dict, where: str) -> None:
        body = answer["body"] or {}
        assert (answer["status"], answer["kind"]) == (200, None), (
            f"GetConfiguration in {where} answered {answer!r}")
        assert base64.b64decode(body.get("content", "")) == content, (
            f"GetConfiguration in {where} served {body.get('content')!r}")
        assert body.get("contentType") == "application/json", (
            f"GetConfiguration in {where} served content type {body.get('contentType')!r}")

    live, idle = ask("live", "idle")
    assert_served(live, "the deployed environment")
    assert idle == {
        "status": 400,
        "kind": "ValidationException",
        "body": {
            "__type": "ValidationException",
            "message": "Deployment not found",
            "reason": "FIELD_VALIDATION_FAILED",
            "errors": [{"semanticError": {"problem": "RESOURCE_NOT_FOUND", "item": "Deployment"}}],
        },
    }, f"GetConfiguration in the environment without a deployment answered {idle!r}"

    # The refused environment now receives the same version.
    _deploy(ctx, appconfig, app, envs["idle"], strategy, prof, hosted)
    until = time.monotonic() + min(120.0, ctx.time_left() or 120.0)
    while True:
        (idle,) = ask("idle")
        if idle["status"] == 200 or time.monotonic() > until:
            break
        time.sleep(2)
    assert_served(idle, "the environment after its deployment")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
