"""get-flag-on-unreadable-freeform-profile-rejected."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-flag-on-unreadable-freeform-profile-rejected"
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



@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GetFlag refuses with ValidationException FLAG_UNREADABLE a freeform profile whose value for
    the key is not a flag (a JSON string, or text/plain content), while GetConfiguration serves both
    and GetFlag serves the key from a flag profile.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/cloud-extensions-ext-appconfig-using.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/cloud-extensions-ext-appconfig-http-examples.html
    """
    ac = ctx.client("appconfig")
    cx = ctx.client("cloudextensions")
    iam = ctx.client("iam")
    lam = ctx.client("lambda", config=Config(read_timeout=90, retries={"max_attempts": 1}))
    logs = ctx.client("logs")
    ssm = ctx.client("ssm")
    mark = {"sim2real": CHECK}
    base = ctx.unique_name("sim2real-cxfree-")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    app = ac.create_application(Name=base, Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app),
                             "ResourceNotFoundException"))
    env = ac.create_environment(ApplicationId=app, Name="canary", Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(ApplicationId=app, EnvironmentId=env,
                                      DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    strategy = ac.create_deployment_strategy(
        Name=base, DeploymentDurationInMinutes=0, FinalBakeTimeInMinutes=0, GrowthFactor=100,
        ReplicateTo="NONE", Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy),
                             "ResourceNotFoundException"))

    def deployed(label: str, document, content_type="application/json", **kind) -> str:
        profile = ac.create_configuration_profile(
            ApplicationId=app, Name=label, LocationUri="hosted", Tags=mark, **kind)["Id"]
        ctx.on_cleanup(_teardown(
            lambda: ac.delete_configuration_profile(
                ApplicationId=app, ConfigurationProfileId=profile,
                DeletionProtectionCheck="BYPASS"),
            "ResourceNotFoundException"))
        number = ac.create_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile, ContentType=content_type,
            Content=document if isinstance(document, bytes) else json.dumps(document).encode(),
        )["VersionNumber"]
        ctx.on_cleanup(_teardown(
            lambda: ac.delete_hosted_configuration_version(
                ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=number),
            "ResourceNotFoundException"))
        _deploy(ac, app, env, profile, strategy, number, mark, _cap(ctx, 240))
        return profile

    scalar = deployed("scalar-json", {"rollout": "yes"})
    text = deployed("plain-text", b"rollout=on", "text/plain")
    flags = deployed("real-flags", {
        "version": "1", "flags": {"rollout": {"name": "rollout"}},
        "values": {"rollout": {"enabled": True}}}, Type="AWS.AppConfig.FeatureFlags")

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
    env_arn = (f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:application/{app}"
               f"/environment/{env}")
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
            {"Effect": "Allow",
             "Resource": [f"{env_arn}/configuration/{p}" for p in (scalar, text, flags)],
             "Action": ["appconfig:StartConfigurationSession",
                        "appconfig:GetLatestConfiguration"]},
            # The group exists before the function, so the role needs no CreateLogGroup.
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": [group_arn, f"{group_arn}:*"]},
        ]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=base, PolicyName="reader"),
                             "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=base)["Role"]["Arn"]

    logs.create_log_group(logGroupName=group, tags=mark)
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    layer = ssm.get_parameter(Name=_LAYER)["Parameter"]["Value"]
    _launch(lam, base, role_arn, layer, base)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=base),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=base, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    where = {"application": app, "environment": env}

    def flag_of(profile: str) -> dict:
        return {"target": "GetFlag",
                "params": {**where, "configuration": profile, "flag": "rollout"}}

    def whole(profile: str) -> dict:
        return {"target": "GetConfiguration", "params": {**where, "configuration": profile}}

    (from_flags, scalar_doc, text_doc, scalar_flag, text_flag, after) = _call(
        lam, base, [flag_of(flags), whole(scalar), whole(text), flag_of(scalar), flag_of(text),
                    flag_of(flags)])

    enabled = {"status": 200, "body": {"enabled": True}}
    assert from_flags == enabled, f"GetFlag on the flag profile answered {from_flags!r}"
    assert scalar_doc["status"] == 200 and json.loads(
        base64.b64decode(scalar_doc["body"]["content"])) == {"rollout": "yes"}, (
        f"GetConfiguration on the JSON string profile answered {scalar_doc!r}")
    assert text_doc["status"] == 200 and text_doc["body"]["contentType"] == "text/plain" and (
        base64.b64decode(text_doc["body"]["content"]) == b"rollout=on"), (
        f"GetConfiguration on the text profile answered {text_doc!r}")

    for profile, answer in ((scalar, scalar_flag), (text, text_flag)):
        expected = {"status": 400, "body": {
            "__type": "ValidationException", "reason": "FIELD_VALIDATION_FAILED",
            "message": (f"unable to read flag 'rollout' from configuration '{profile}'; use a "
                        "configuration type that supports flags (e.g. AWS.AppConfig.FeatureFlags)"),
            "errors": [{"semanticError": {
                "problem": "FLAG_UNREADABLE", "item": "flag", "value": "rollout"}}],
        }}
        assert answer == expected, f"GetFlag on a profile holding no flag answered {answer!r}"
    assert after == enabled, f"after the refusals GetFlag on the flag profile answered {after!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
