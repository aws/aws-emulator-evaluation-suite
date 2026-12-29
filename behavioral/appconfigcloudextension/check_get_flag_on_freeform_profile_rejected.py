"""get-flag-on-freeform-profile-rejected."""
from __future__ import annotations

import base64
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'get-flag-on-freeform-profile-rejected'
GROUP = 'flag-profile-type'
SERVICES = ['appconfigcloudextension']

_LAYER_NAME_PARAM = "/aws/service/aws-cloudextensions/lambda-layer-x86_64"

_LOCAL_CLIENT = '''
import json
import urllib.error
import urllib.request


def handler(event, context):
    replies = []
    for target, body in event["batch"]:
        req = urllib.request.Request(
            "http://localhost:5333/appconfig/", method="POST", data=json.dumps(body).encode(),
            headers={"X-Amz-Target": "AppConfig." + target,
                     "Content-Type": "application/x-amz-json-1.1"})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                replies.append([resp.status, json.loads(resp.read() or b"null")])
        except urllib.error.HTTPError as err:
            replies.append([err.code, json.loads(err.read() or b"null")])
        except urllib.error.URLError as err:
            replies.append([None, repr(err.reason)])
    return replies
'''

# One flag document, stored once as feature flags and once as freeform JSON.
_DOCUMENT = json.dumps({
    "version": "1",
    "flags": {"rollout": {"name": "rollout"}},
    "values": {"rollout": {"enabled": True}},
}).encode()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone (references/cleanup-and-leaks.md).
    """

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
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    Raises if it is still coming back when ``budget_s`` runs out: declare it in
    cleanup.leftovers rather than pretend it converged.
    """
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


def _await_deployment(ctx, ac, app: str, env: str, number: int) -> None:
    left = ctx.time_left()
    cap = 240.0 if left is None else max(5.0, min(240.0, left - 150.0))
    stop = time.monotonic() + cap
    while True:
        state = ac.get_deployment(ApplicationId=app, EnvironmentId=env,
                                  DeploymentNumber=number)["State"]
        if state == "COMPLETE":
            return
        assert state not in ("ROLLED_BACK", "REVERTED"), f"deployment {number} ended {state!r}"
        assert time.monotonic() < stop, f"deployment {number} is {state!r} after {cap:.0f} s"
        time.sleep(2)


def _hosted_profile(ctx, ac, app: str, name: str, kind: str) -> str:
    """A hosted profile of ``kind`` holding the shared document as its version 1."""
    pid = ac.create_configuration_profile(
        ApplicationId=app, Name=name, LocationUri="hosted", Type=kind,
        Tags={"sim2real": CHECK})["Id"]
    ctx.on_cleanup(_teardown(lambda p=pid: ac.delete_configuration_profile(
        ApplicationId=app, ConfigurationProfileId=p, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{4,7}", pid), f"{kind} profile id has shape {pid!r}"
    number = ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=pid, Content=_DOCUMENT,
        ContentType="application/json", VersionLabel="first")["VersionNumber"]
    ctx.on_cleanup(_teardown(lambda p=pid, n=number: ac.delete_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=p, VersionNumber=n),
        "ResourceNotFoundException"))
    assert number == 1, f"the {kind} profile's first version is {number!r}"
    return pid


def _runtime_role(ctx, iam, name: str, partition: str, app: str) -> str:
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]})
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert role["RoleName"] == name, f"the role is named {role['RoleName']!r}"
    group = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{name}"
    inline = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents"], "Resource": [group, group + ":*"]},
        # SyncState, which loads the runtime profile, takes no resource ARN.
        {"Effect": "Allow", "Action": ["cloudextensions:SyncState"], "Resource": ["*"]},
        {"Effect": "Allow",
         "Action": ["appconfig:GetLatestConfiguration", "appconfig:StartConfigurationSession"],
         "Resource": [f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:application/{app}/*"]},
    ]})
    iam.put_role_policy(RoleName=name, PolicyName="local-runtime", PolicyDocument=inline)
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role_policy(
        RoleName=n, PolicyName="local-runtime"), "NoSuchEntity"))
    return role["Arn"]


def _extension_profile(ctx, cx, name: str) -> str:
    created = cx.create_profile(
        name=name, tags={"sim2real": CHECK},
        extensionDefaults={"interfaceDefaults": {"http": {"authentication": {"none": True}}}})
    ident = created["id"]
    ctx.on_cleanup(_teardown(lambda i=ident: cx.delete_profile(identifier=i),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10,63}", ident), f"runtime profile id has shape {ident!r}"
    added = cx.create_profile_entry(
        profileIdentifier=ident, extensionIdentifier="aws:appconfig",
        versionPolicy={"updateStrategy": "AUTOMATIC", "versionSelector": "1.x.x"},
        approve=["appconfigdata"], tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda i=ident, e=added["id"]: cx.delete_profile_entry(
        profileIdentifier=i, identifier=e), "ResourceNotFoundException"))
    assert added["extensionId"] == "aws:appconfig", f"entry names {added['extensionId']!r}"
    return ident


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GetFlag finds no flag in a freeform profile even when its content is a flag document,
    while the same document in a feature flag profile serves the flag.
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/cloud-extensions-ext-appconfig-http-examples.html
    """
    ac = ctx.client("appconfig")
    cx = ctx.client("cloudextensions")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-cxtype-")

    layer = ctx.client("ssm").get_parameter(Name=_LAYER_NAME_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:lambda:{ctx.region}:\d{{12}}:layer:[\w-]+:\d+", layer), (
        f"the layer parameter holds {layer!r}")
    partition = layer.split(":")[1]

    app = ac.create_application(Name=name, Tags={"sim2real": CHECK})["Id"]
    ctx.on_cleanup(_teardown(lambda a=app: ac.delete_application(ApplicationId=a),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{4,7}", app), f"application id has shape {app!r}"
    freeform = _hosted_profile(ctx, ac, app, "plain-json", "AWS.Freeform")
    flagset = _hosted_profile(ctx, ac, app, "flag-set", "AWS.AppConfig.FeatureFlags")

    env = ac.create_environment(ApplicationId=app, Name="stage", Tags={"sim2real": CHECK})["Id"]
    ctx.on_cleanup(_teardown(lambda e=env: ac.delete_environment(
        ApplicationId=app, EnvironmentId=e, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{4,7}", env), f"environment id has shape {env!r}"
    strategy = ac.create_deployment_strategy(
        Name=name, DeploymentDurationInMinutes=0, FinalBakeTimeInMinutes=0, GrowthFactor=100,
        ReplicateTo="NONE", Tags={"sim2real": CHECK})["Id"]
    ctx.on_cleanup(_teardown(lambda s=strategy: ac.delete_deployment_strategy(
        DeploymentStrategyId=s), "ResourceNotFoundException"))
    # An environment takes one deployment at a time, so the two profiles go out in turn.
    for profile in (freeform, flagset):
        number = ac.start_deployment(
            ApplicationId=app, EnvironmentId=env, DeploymentStrategyId=strategy,
            ConfigurationProfileId=profile, ConfigurationVersion="1",
            Tags={"sim2real": CHECK})["DeploymentNumber"]
        _await_deployment(ctx, ac, app, env, number)

    role = _runtime_role(ctx, iam, name, partition, app)
    runtime = _extension_profile(ctx, cx, name)
    # The runtime layer logs at shutdown, which can land a minute after the function is deleted.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}", reads=6, interval_s=10.0,
                                           budget_s=240.0))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("local_client.py", _LOCAL_CLIENT)
    for attempt in range(1, 11):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Architectures=["x86_64"], Role=role,
                Handler="local_client.handler", Code={"ZipFile": archive.getvalue()},
                Layers=[layer], Timeout=60, MemorySize=256, Tags={"sim2real": CHECK},
                Environment={"Variables": {"AWS_CLOUDEXTENSIONS_PROFILE": runtime}})
            break
        except ClientError as exc:
            # Until the new role reaches Lambda, the create names it as not assumable.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 10:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda f=name: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    scope = {"application": app, "environment": env}
    batch = [
        ["GetFlag", {**scope, "configuration": flagset, "flag": "rollout"}],
        ["GetFlag", {**scope, "configuration": freeform, "flag": "rollout"}],
        ["GetConfiguration", {**scope, "configuration": freeform}],
        ["GetConfiguration", {**scope, "configuration": flagset}],
        ["GetFlag", {**scope, "configuration": flagset, "flag": "rollout"}],
    ]
    out = lam.invoke(FunctionName=name, Payload=json.dumps({"batch": batch}).encode())
    replies = json.loads(out["Payload"].read())
    assert "FunctionError" not in out, f"the function raised {replies!r}"
    assert isinstance(replies, list) and len(replies) == len(batch), (
        f"{len(batch)} calls came back as {replies!r}")
    control, refused, plain_read, flag_read, again = replies

    assert control == [200, {"enabled": True}], (
        f"GetFlag on the feature flag profile answered {control!r}")

    status, body = refused
    assert status == 400, f"GetFlag on the freeform profile answered {refused!r}"
    assert isinstance(body, dict), f"the refusal body is {body!r}"
    assert body.get("__type") == "ValidationException", f"refusal type is {body.get('__type')!r}"
    assert body.get("reason") == "FIELD_VALIDATION_FAILED", f"refusal reason is {body!r}"
    # Freeform content is never read as flags, so the flag it spells out is not found.
    assert body.get("message") == f"flag 'rollout' not found in configuration '{freeform}'", (
        f"refusal message is {body.get('message')!r}")
    assert body.get("errors") == [{"semanticError": {
        "problem": "FLAG_NOT_FOUND", "item": "flag", "value": "rollout"}}], (
        f"refusal errors are {body.get('errors')!r}")

    # The refused profile is still deployed and served as the freeform content it holds.
    assert plain_read[0] == 200, f"GetConfiguration on the freeform profile answered {plain_read!r}"
    assert base64.b64decode(plain_read[1]["content"]) == _DOCUMENT, (
        f"the freeform profile served {plain_read[1]!r}")
    assert plain_read[1]["contentType"] == "application/json", (
        f"the freeform content type is {plain_read[1]['contentType']!r}")
    assert plain_read[1]["versionLabel"] == "first", f"freeform read is {plain_read[1]!r}"
    assert flag_read[0] == 200, f"GetConfiguration on the flag profile answered {flag_read!r}"
    # A feature flag profile is served in its simplified form: each key with its values.
    served = json.loads(base64.b64decode(flag_read[1]["content"]))
    assert served == {"rollout": {"enabled": True}}, f"the flag profile served {served!r}"
    assert again == control, f"GetFlag after the refusal answered {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
