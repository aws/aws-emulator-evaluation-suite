"""get-flag-response-omits-absent-variant-and-attributes."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'get-flag-response-omits-absent-variant-and-attributes'
GROUP = 'flag-shape'
SERVICES = ['appconfigcloudextension']

_RUNTIME_LAYER = "/aws/service/aws-cloudextensions/lambda-layer-x86_64"

_FUNCTION_SOURCE = '''
import json
import urllib.error
import urllib.request

LOCAL = "http://localhost:5333/appconfig/"


def _send(operation, params):
    req = urllib.request.Request(
        LOCAL, data=json.dumps(params).encode(), method="POST",
        headers={"Content-Type": "application/x-amz-json-1.1",
                 "X-Amz-Target": "AppConfig." + operation})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return {"code": resp.status, "body": json.loads(resp.read() or b"null")}
    except urllib.error.HTTPError as err:
        return {"code": err.code, "body": json.loads(err.read() or b"null")}
    except urllib.error.URLError as err:
        return {"code": None, "body": repr(err.reason)}


def handler(event, context):
    return [_send(item["operation"], item["params"]) for item in event["requests"]]
'''

# Flags that have, or lack, variants and attributes, each served as one plain or variant value.
_FLAG_SET = {
    "version": "1",
    "flags": {
        "bare": {"name": "bare"},
        "sized": {"name": "sized", "attributes": {
            "limit": {"constraints": {"type": "number"}},
            "label": {"constraints": {"type": "string"}},
        }},
        "paused": {"name": "paused", "attributes": {
            "limit": {"constraints": {"type": "number"}},
        }},
        "tiered": {"name": "tiered", "attributes": {
            "limit": {"constraints": {"type": "number"}},
        }},
    },
    "values": {
        "bare": {"enabled": True},
        "sized": {"enabled": True, "limit": 40, "label": "medium"},
        "paused": {"enabled": False, "limit": 7},
        "tiered": {"_variants": [
            {"name": "boosted", "enabled": True, "rule": '(eq $plan "pro")',
             "attributeValues": {"limit": 90}},
            {"name": "basic", "enabled": True},
        ]},
    },
}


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


def _short_id(value: str, what: str) -> str:
    assert re.fullmatch(r"[a-z0-9]{4,7}", value), f"{what} id has shape {value!r}"
    return value


def _publish_flags(ctx, ac, base: str) -> dict:
    """An application whose one environment has the flag set deployed, all at once."""
    labels = {"sim2real": CHECK}
    app = ac.create_application(Name=base, Tags=labels)["Id"]
    ctx.on_cleanup(_teardown(lambda a=app: ac.delete_application(ApplicationId=a),
                             "ResourceNotFoundException"))
    _short_id(app, "application")

    prof = ac.create_configuration_profile(
        ApplicationId=app, Name="toggles", LocationUri="hosted",
        Type="AWS.AppConfig.FeatureFlags", Tags=labels)["Id"]
    ctx.on_cleanup(_teardown(lambda p=prof: ac.delete_configuration_profile(
        ApplicationId=app, ConfigurationProfileId=p, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    _short_id(prof, "configuration profile")

    ver = ac.create_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=prof,
        Content=json.dumps(_FLAG_SET).encode(), ContentType="application/json")["VersionNumber"]
    ctx.on_cleanup(_teardown(lambda v=ver: ac.delete_hosted_configuration_version(
        ApplicationId=app, ConfigurationProfileId=prof, VersionNumber=v),
        "ResourceNotFoundException"))
    assert ver == 1, f"a new profile's first hosted version is {ver!r}"

    env = ac.create_environment(ApplicationId=app, Name="prod", Tags=labels)["Id"]
    ctx.on_cleanup(_teardown(lambda e=env: ac.delete_environment(
        ApplicationId=app, EnvironmentId=e, DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    _short_id(env, "environment")

    strat = ac.create_deployment_strategy(
        Name=base, DeploymentDurationInMinutes=0, FinalBakeTimeInMinutes=0, GrowthFactor=100,
        ReplicateTo="NONE", Tags=labels)["Id"]
    ctx.on_cleanup(_teardown(lambda s=strat: ac.delete_deployment_strategy(
        DeploymentStrategyId=s), "ResourceNotFoundException"))
    _short_id(strat, "deployment strategy")

    num = ac.start_deployment(
        ApplicationId=app, EnvironmentId=env, ConfigurationProfileId=prof,
        DeploymentStrategyId=strat, ConfigurationVersion=str(ver), Tags=labels)["DeploymentNumber"]
    left = ctx.time_left()
    until = time.monotonic() + (240.0 if left is None else max(5.0, min(240.0, left - 120.0)))
    state = ac.get_deployment(ApplicationId=app, EnvironmentId=env, DeploymentNumber=num)["State"]
    while state != "COMPLETE":
        assert state not in ("ROLLED_BACK", "REVERTED"), f"deployment finished as {state!r}"
        assert time.monotonic() < until, f"deployment still {state!r} at its deadline"
        time.sleep(2)
        state = ac.get_deployment(ApplicationId=app, EnvironmentId=env,
                                  DeploymentNumber=num)["State"]
    return {"application": app, "environment": env, "configuration": prof}


def _function_role(ctx, iam, base: str, partition: str, app: str) -> str:
    """A Lambda role that writes its own logs, syncs its runtime profile and reads the app."""
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "lambda.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=base, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=base: iam.delete_role(RoleName=r), "NoSuchEntity"))
    assert arn == f"arn:{partition}:iam::{ctx.account}:role/{base}", f"role ARN is {arn!r}"
    logs_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{base}"
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": [logs_arn, logs_arn + ":*"],
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]},
        # The runtime fetches its profile through this action, which has no resource type.
        {"Effect": "Allow", "Resource": "*", "Action": "cloudextensions:SyncState"},
        {"Effect": "Allow",
         "Resource": f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:application/{app}/*",
         "Action": ["appconfig:StartConfigurationSession", "appconfig:GetLatestConfiguration"]},
    ]}
    iam.put_role_policy(RoleName=base, PolicyName="extension-reads",
                        PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(lambda r=base: iam.delete_role_policy(
        RoleName=r, PolicyName="extension-reads"), "NoSuchEntity"))
    return arn


def _runtime_profile(ctx, cx, base: str) -> str:
    """A runtime profile with unauthenticated local calls and the AppConfig extension approved."""
    made = cx.create_profile(
        name=base, tags={"sim2real": CHECK},
        extensionDefaults={"interfaceDefaults": {"http": {"authentication": {"none": True}}}})
    pid = made["id"]
    ctx.on_cleanup(_teardown(lambda p=pid: cx.delete_profile(identifier=p),
                             "ResourceNotFoundException"))
    assert made["name"] == base, f"the profile is named {made['name']!r}"
    entry = cx.create_profile_entry(
        profileIdentifier=pid, extensionIdentifier="aws:appconfig", approve=["appconfigdata"],
        versionPolicy={"updateStrategy": "AUTOMATIC", "versionSelector": "1.x.x"},
        tags={"sim2real": CHECK})
    eid = entry["id"]
    ctx.on_cleanup(_teardown(lambda e=eid: cx.delete_profile_entry(
        profileIdentifier=pid, identifier=e), "ResourceNotFoundException"))
    assert entry["extensionId"] == "aws:appconfig", f"entry extension is {entry['extensionId']!r}"
    return pid


def _deploy_function(ctx, lam, base: str, role: str, layer: str, profile: str) -> None:
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _FUNCTION_SOURCE)
    spec = dict(FunctionName=base, Runtime="python3.13", Handler="main.handler", Role=role,
                Code={"ZipFile": archive.getvalue()}, Layers=[layer], Timeout=60,
                MemorySize=256, Architectures=["x86_64"], Tags={"sim2real": CHECK},
                Environment={"Variables": {"AWS_CLOUDEXTENSIONS_PROFILE": profile}})
    for attempt in range(1, 11):
        try:
            lam.create_function(**spec)
            break
        except ClientError as exc:
            # Lambda refuses a just-created role until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 10:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda f=base: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=base, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _run_requests(lam, fn: str, requests: list) -> list:
    out = lam.invoke(FunctionName=fn, Payload=json.dumps({"requests": requests}).encode())
    answers = json.loads(out["Payload"].read())
    assert "FunctionError" not in out, f"the function raised: {answers!r}"
    assert isinstance(answers, list) and len(answers) == len(requests), (
        f"{len(requests)} requests answered with {answers!r}")
    return answers


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GetFlag leaves variant out for a flag without variants and attributes out for a flag
    or variant without attribute values, while a sibling that has them returns both.
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/cloud-extensions-ext-appconfig-http-examples.html
    """
    ac = ctx.client("appconfig")
    cx = ctx.client("cloudextensions")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    base = ctx.unique_name("sim2real-cxshape-")

    layer = ctx.client("ssm").get_parameter(Name=_RUNTIME_LAYER)["Parameter"]["Value"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:lambda:{ctx.region}:\d{{12}}:layer:[\w-]+:\d+", layer), (
        f"the runtime layer parameter is {layer!r}")
    partition = layer.split(":")[1]

    target = _publish_flags(ctx, ac, base)
    role = _function_role(ctx, iam, base, partition, target["application"])
    profile = _runtime_profile(ctx, cx, base)
    # Shutdown output of the runtime layer may recreate the group well after the delete.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{base}", reads=6,
                                           interval_s=10.0, budget_s=240.0))
    _deploy_function(ctx, lam, base, role, layer, profile)

    asks = {
        "bare": ("bare", None),
        "bare-with-context": ("bare", {"plan": "pro"}),
        "sized": ("sized", None),
        "sized-with-context": ("sized", {"plan": "pro"}),
        "paused": ("paused", None),
        "tiered-pro": ("tiered", {"plan": "pro"}),
        "tiered-free": ("tiered", {"plan": "free"}),
    }
    requests = []
    for flag, context in asks.values():
        params = {**target, "flag": flag}
        if context is not None:
            params["context"] = context
        requests.append({"operation": "GetFlag", "params": params})
    seen = dict(zip(asks, _run_requests(lam, base, requests)))

    sized = {"enabled": True, "attributes": {"limit": {"number": 40},
                                             "label": {"string": "medium"}}}
    want = {
        "bare": {"enabled": True},
        "bare-with-context": {"enabled": True},
        "sized": sized,
        "sized-with-context": sized,
        "paused": {"enabled": False},
        "tiered-pro": {"enabled": True, "variant": "boosted",
                       "attributes": {"limit": {"number": 90}}},
        "tiered-free": {"enabled": True, "variant": "basic"},
    }
    for label, body in want.items():
        got = seen[label]
        assert got == {"code": 200, "body": body}, (
            f"GetFlag {label} answered {got!r}, expected status 200 with body {body!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
