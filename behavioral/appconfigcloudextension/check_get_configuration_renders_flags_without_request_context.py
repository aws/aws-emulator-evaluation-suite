"""get-configuration-renders-flags-without-request-context."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-configuration-renders-flags-without-request-context"
GROUP = "feature-flags"
SERVICES = ["appconfigcloudextension"]

_LAYER = "/aws/service/aws-cloudextensions/lambda-layer-x86_64"

# Each invocation sends its steps to the runtime on localhost, in order, and returns every
# answer's status and parsed body.
_FUNCTION_SOURCE = '''
import json
import urllib.error
import urllib.request

LOCAL = "http://localhost:5333/appconfig/"


def _send(target, params):
    request = urllib.request.Request(
        LOCAL, method="POST", data=json.dumps(params).encode(),
        headers={"Content-Type": "application/x-amz-json-1.1",
                 "X-Amz-Target": "AppConfig." + target},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as answer:
            return answer.status, json.loads(answer.read() or b"null")
    except urllib.error.HTTPError as refusal:
        return refusal.code, json.loads(refusal.read() or b"null")


def handler(event, context):
    results = []
    for step in event["steps"]:
        status, body = _send(step["target"], step["params"])
        results.append({"status": status, "body": body})
    return results
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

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
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _cap(ctx, wanted: float) -> float:
    """A wait bound that leaves room for teardown inside the check's own budget."""
    left = ctx.time_left()
    return wanted if left is None else max(10.0, min(wanted, left - 120))


def _package() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("index.py", _FUNCTION_SOURCE)
    return raw.getvalue()


def _deploy(ac, app: str, env: str, profile: str, strategy: str, number: int, mark: dict,
            budget_s: float) -> None:
    """Deploy hosted version ``number`` and wait for the deployment to complete."""
    started = ac.start_deployment(
        ApplicationId=app, EnvironmentId=env, ConfigurationProfileId=profile,
        DeploymentStrategyId=strategy, ConfigurationVersion=str(number), Tags=mark,
    )["DeploymentNumber"]
    ac.get_waiter("deployment_complete").wait(
        ApplicationId=app, EnvironmentId=env, DeploymentNumber=started,
        WaiterConfig={"Delay": 2, "MaxAttempts": max(5, int(budget_s // 2))},
    )


def _launch(lam, name: str, role_arn: str, layer: str, runtime_profile: str) -> None:
    """Create the function; a role created moments ago is refused until Lambda can assume it."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": _package()}, Architectures=["x86_64"],
                Layers=[layer], Timeout=60, MemorySize=256, Tags={"sim2real": CHECK},
                Environment={"Variables": {"AWS_CLOUDEXTENSIONS_PROFILE": runtime_profile}},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _call(lam, name: str, steps: list) -> list:
    reply = lam.invoke(FunctionName=name, Payload=json.dumps({"steps": steps}).encode())
    text = reply["Payload"].read().decode()
    assert "FunctionError" not in reply, f"the function raised: {text[:600]!r}"
    results = json.loads(text)
    assert isinstance(results, list) and len(results) == len(steps), (
        f"{len(steps)} steps came back as {results!r}")
    return results



def _flags() -> dict:
    """A plain flag with one attribute, and a flag whose enabled variant needs a context match."""
    return {
        "version": "1",
        "flags": {
            "banner": {"name": "banner",
                       "attributes": {"color": {"constraints": {"type": "string"}}}},
            "pricing": {"name": "pricing",
                        "attributes": {"tier": {"constraints": {"type": "number"}}}},
        },
        "values": {
            "banner": {"enabled": True, "color": "teal"},
            "pricing": {"_variants": [
                {"name": "pro", "enabled": True, "rule": '(eq $plan "pro")',
                 "attributeValues": {"tier": 3}},
                {"name": "basic", "enabled": False, "attributeValues": {"tier": 1}},
            ]},
        },
    }


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """For a feature flag profile, GetConfiguration serves every flag as JSON evaluated without a
    context, so a multi-variant flag shows its default variant even where GetFlag with a matching
    context serves another variant.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/cloud-extensions-ext-appconfig-using.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/cloud-extensions-ext-appconfig-how-it-works.html
    """
    ac = ctx.client("appconfig")
    cx = ctx.client("cloudextensions")
    iam = ctx.client("iam")
    lam = ctx.client("lambda", config=Config(read_timeout=90, retries={"max_attempts": 1}))
    logs = ctx.client("logs")
    ssm = ctx.client("ssm")
    mark = {"sim2real": CHECK}
    base = ctx.unique_name("sim2real-cxffr-")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    app = ac.create_application(Name=base, Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app),
                             "ResourceNotFoundException"))
    env = ac.create_environment(ApplicationId=app, Name="beta", Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(ApplicationId=app, EnvironmentId=env,
                                      DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    profile = ac.create_configuration_profile(
        ApplicationId=app, Name="toggles", LocationUri="hosted",
        Type="AWS.AppConfig.FeatureFlags", Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app, ConfigurationProfileId=profile,
                                                DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    number = ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=profile, ContentType="application/json",
        Content=json.dumps(_flags()).encode(),
    )["VersionNumber"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=number),
        "ResourceNotFoundException"))
    strategy = ac.create_deployment_strategy(
        Name=base, DeploymentDurationInMinutes=0, FinalBakeTimeInMinutes=0, GrowthFactor=100,
        ReplicateTo="NONE", Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy),
                             "ResourceNotFoundException"))

    runtime = cx.create_profile(
        name=base, tags=mark,
        extensionDefaults={"interfaceDefaults": {"http": {"authentication": {"none": True}}}},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: cx.delete_profile(identifier=runtime),
                             "ResourceNotFoundException"))
    entry = cx.create_profile_entry(
        profileIdentifier=runtime, extensionIdentifier="aws:appconfig", approve=["appconfigdata"],
        versionPolicy={"updateStrategy": "AUTOMATIC", "versionSelector": "1.x.x"}, tags=mark,
    )["id"]
    ctx.on_cleanup(_teardown(
        lambda: cx.delete_profile_entry(profileIdentifier=runtime, identifier=entry),
        "ResourceNotFoundException"))

    group = f"/aws/lambda/{base}"
    group_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    config_arn = (f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:application/{app}"
                  f"/environment/{env}/configuration/{profile}")
    iam.create_role(
        RoleName=base, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"Service": "lambda.amazonaws.com"}}]}),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=base), "NoSuchEntity"))
    iam.put_role_policy(RoleName=base, PolicyName="reader", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "cloudextensions:SyncState", "Resource": "*"},
            {"Effect": "Allow", "Resource": config_arn,
             "Action": ["appconfig:StartConfigurationSession",
                        "appconfig:GetLatestConfiguration"]},
            # The group exists before the function, so the role needs no CreateLogGroup.
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": [group_arn, f"{group_arn}:*"]},
        ]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=base, PolicyName="reader"),
                             "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=base)["Role"]["Arn"]

    _deploy(ac, app, env, profile, strategy, number, mark, _cap(ctx, 240))

    logs.create_log_group(logGroupName=group, tags=mark)
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    layer = ssm.get_parameter(Name=_LAYER)["Parameter"]["Value"]
    _launch(lam, base, role_arn, layer, base)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=base),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=base, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    where = {"application": app, "environment": env, "configuration": profile}
    whole, pro = _call(lam, base, [
        {"target": "GetConfiguration", "params": where},
        {"target": "GetFlag", "params": {**where, "flag": "pricing", "context": {"plan": "pro"}}},
    ])

    assert pro == {"status": 200, "body": {
        "enabled": True, "variant": "pro", "attributes": {"tier": {"number": 3}}}}, (
        f"GetFlag for pricing with plan pro answered {pro!r}")
    assert whole["status"] == 200, f"GetConfiguration answered {whole!r}"
    assert whole["body"]["contentType"] == "application/json", (
        f"a flag profile was served with contentType {whole['body']['contentType']!r}")
    rendered = json.loads(base64.b64decode(whole["body"]["content"]))
    # The default variant is disabled, so it is rendered without its attribute values.
    expected = {"banner": {"enabled": True, "color": "teal"},
                "pricing": {"enabled": False, "_variant": "basic"}}
    assert rendered == expected, (
        f"GetConfiguration rendered the flags as {rendered!r}, not {expected!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
