"""get-configuration-serves-deployed-hosted-version."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-configuration-serves-deployed-hosted-version"
GROUP = "configuration"
SERVICES = ["appconfigcloudextension"]

_LAYER_PARAMETER = "/aws/service/aws-cloudextensions/lambda-layer-x86_64"

# The function posts each requested operation to the extension on localhost and hands back
# the raw HTTP status, headers and body, so the check grades the extension's own answer.
_HANDLER = '''
import json
import urllib.error
import urllib.request

BASE = "http://localhost:5333/appconfig/"


def handler(event, context):
    answers = []
    for call in event["calls"]:
        req = urllib.request.Request(
            BASE,
            data=json.dumps(call["input"]).encode(),
            method="POST",
            headers={
                "X-Amz-Target": "AppConfig." + call["operation"],
                "Content-Type": "application/x-amz-json-1.1",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=40) as resp:
                answers.append({"status": resp.status, "headers": dict(resp.headers),
                                "body": resp.read().decode()})
        except urllib.error.HTTPError as err:
            answers.append({"status": err.code, "headers": dict(err.headers),
                            "body": err.read().decode()})
    return answers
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _budget(ctx, floor: float, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - 90))


def _await_deployment(ac, app_id: str, env_id: str, number: int, budget_s: float) -> dict:
    """Poll the deployment until it reaches a terminal state."""
    deadline = time.monotonic() + budget_s
    while True:
        dep = ac.get_deployment(
            ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number
        )
        if dep["State"] in ("COMPLETE", "ROLLED_BACK", "REVERTED"):
            return dep
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment still {dep['State']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _create_function(lam, **kwargs) -> None:
    """Create the function, waiting out the new role's propagation (bounded)."""
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The extension's GetConfiguration serves the content, content type and version label of
    the hosted version deployed to the environment, not a later undeployed version, read
    through the local runtime endpoint.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/cloud-extensions-ext-appconfig-using.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/cloud-extensions-ext-appconfig-lambda-example.html
    """
    ac = ctx.client("appconfig")
    cx = ctx.client("cloudextensions")
    iam = ctx.client("iam")
    lam = ctx.client("lambda", config=Config(read_timeout=120, retries={"max_attempts": 1}))
    logs = ctx.client("logs")
    ssm = ctx.client("ssm")
    mark = {"sim2real": CHECK}
    acct = ctx.client("sts").get_caller_identity()["Account"]

    strategy = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-cxgc-ds-"), DeploymentDurationInMinutes=0,
        FinalBakeTimeInMinutes=0, GrowthFactor=100, ReplicateTo="NONE", Tags=mark,
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy),
                             "ResourceNotFoundException"))

    app_name = ctx.unique_name("sim2real-cxgc-app-")
    app_id = ac.create_application(Name=app_name, Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    env_name = ctx.unique_name("sim2real-cxgc-env-")
    env_id = ac.create_environment(ApplicationId=app_id, Name=env_name, Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(ApplicationId=app_id, EnvironmentId=env_id,
                                      DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    prof_name = ctx.unique_name("sim2real-cxgc-cp-")
    prof_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=prof_name, LocationUri="hosted", Tags=mark
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app_id,
                                                ConfigurationProfileId=prof_id,
                                                DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))

    def hosted(doc: dict, tag: str) -> int:
        number = ac.create_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=prof_id,
            Content=json.dumps(doc).encode(), ContentType="application/json", VersionLabel=tag,
        )["VersionNumber"]
        ctx.on_cleanup(_teardown(
            lambda: ac.delete_hosted_configuration_version(
                ApplicationId=app_id, ConfigurationProfileId=prof_id, VersionNumber=number),
            "ResourceNotFoundException"))
        return number

    document = {"token": ctx.unique_name("t-"), "limits": {"burst": 7}}
    label = ctx.unique_name("label-")
    version = hosted(document, label)
    # A later version exists but is never deployed, so serving it would be wrong.
    later = {"token": ctx.unique_name("u-"), "limits": {"burst": 9}}
    later_label = ctx.unique_name("later-")
    hosted(later, later_label)

    dep = ac.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy,
        ConfigurationProfileId=prof_id, ConfigurationVersion=str(version), Tags=mark,
    )
    done = _await_deployment(ac, app_id, env_id, dep["DeploymentNumber"],
                             _budget(ctx, 30, 300))
    assert done["State"] == "COMPLETE", f"deployment ended {done['State']!r}, not 'COMPLETE'"

    cx_name = ctx.unique_name("sim2real-cxgc-")
    cx_profile = cx.create_profile(
        name=cx_name, tags=mark,
        extensionDefaults={"interfaceDefaults": {"http": {"authentication": {"none": True}}}},
    )
    cx_id = cx_profile["id"]
    ctx.on_cleanup(_teardown(lambda: cx.delete_profile(identifier=cx_id),
                             "ResourceNotFoundException"))
    entry = cx.create_profile_entry(
        profileIdentifier=cx_id, extensionIdentifier="aws:appconfig",
        versionPolicy={"updateStrategy": "AUTOMATIC", "versionSelector": "1.x.x"},
        approve=["appconfigdata"], tags=mark,
    )
    ctx.on_cleanup(_teardown(
        lambda: cx.delete_profile_entry(profileIdentifier=cx_id, identifier=entry["id"]),
        "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-cxgc-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    fn = ctx.unique_name("sim2real-cxgc-fn-")
    group_arn = f"arn:aws:logs:{ctx.region}:{acct}:log-group:/aws/lambda/{fn}"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "cloudextensions:SyncState", "Resource": "*"},
        {"Effect": "Allow",
         "Action": ["appconfig:StartConfigurationSession", "appconfig:GetLatestConfiguration"],
         "Resource": f"arn:aws:appconfig:{ctx.region}:{acct}:application/{app_id}/*"},
        # No logs:CreateLogGroup, so a flush after the function is deleted cannot recreate it.
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": [group_arn, f"{group_arn}:*"]},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="runtime", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="runtime"),
                             "NoSuchEntity"))

    layer = ssm.get_parameter(Name=_LAYER_PARAMETER)["Parameter"]["Value"]
    logs.create_log_group(logGroupName=f"/aws/lambda/{fn}", tags=mark)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(
        lam, FunctionName=fn, Runtime="python3.13", Handler="index.handler", Role=role_arn,
        Code={"ZipFile": _zip(_HANDLER)}, Timeout=90, MemorySize=256,
        Architectures=["x86_64"], Layers=[layer],
        Environment={"Variables": {"AWS_CLOUDEXTENSIONS_PROFILE": cx_name}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ask = {"application": app_name, "environment": env_name, "configuration": prof_name}
    out = lam.invoke(FunctionName=fn, Payload=json.dumps(
        {"calls": [{"operation": "GetConfiguration", "input": ask},
                   {"operation": "GetConfiguration", "input": ask}]}).encode())
    payload = out["Payload"].read().decode()
    assert "FunctionError" not in out, f"the function failed: {payload[:800]!r}"
    first, second = json.loads(payload)

    assert first["status"] == 200, f"GetConfiguration answered {first!r}"
    body = json.loads(first["body"])
    served = json.loads(base64.b64decode(body["content"]))
    assert served == document, (
        f"served content {served!r}, deployed {document!r}, never deployed {later!r}")
    assert body["contentType"] == "application/json", (
        f"contentType was {body['contentType']!r}, the version was stored as 'application/json'")
    assert body.get("versionLabel") == label, (
        f"versionLabel was {body.get('versionLabel')!r}, the deployed version carries {label!r}, "
        f"the undeployed one {later_label!r}")
    revision = body["revision"]
    assert isinstance(revision, str) and revision, f"revision {revision!r} is not a non-empty string"

    assert second["status"] == 200, f"the repeated GetConfiguration answered {second!r}"
    again = json.loads(second["body"])
    assert again["revision"] == revision and again["content"] == body["content"], (
        f"unchanged content was served as {again!r} after {body!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
