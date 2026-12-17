"""get-flag-context-size-bounds-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-flag-context-size-bounds-rejected"
GROUP = "validation"
SERVICES = ["appconfigcloudextension"]

_LAYER_PARAMETER = "/aws/service/aws-cloudextensions/lambda-layer-x86_64"

# The function relays each request to the extension's local HTTP interface and hands back
# the status, the X-Amzn-Errortype header and the raw body, so the check grades the extension.
_RELAY_SOURCE = '''
import json
import time
import urllib.error
import urllib.request

EXTENSION_URL = "http://localhost:5333/appconfig/"


def _post(operation, params):
    request = urllib.request.Request(
        EXTENSION_URL,
        data=json.dumps(params).encode(),
        method="POST",
        headers={
            "X-Amz-Target": "AppConfig." + operation,
            "Content-Type": "application/x-amz-json-1.1",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status, response.headers.get("X-Amzn-Errortype"), response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.headers.get("X-Amzn-Errortype"), error.read().decode()


def handler(event, context):
    answers = []
    for request in event["requests"]:
        for attempt in range(8):
            status, error_type, body = _post(request["operation"], request["params"])
            # 503 means the extension is still loading, which the extension documents as retryable.
            if status != 503:
                break
            time.sleep(min(0.25 * 2 ** attempt, 2.0))
        answers.append({"status": status, "errorType": error_type, "body": body})
    return answers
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
                    budget_s: float = 40.0) -> None:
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
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _relay_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("relay.py", _RELAY_SOURCE)
    return buf.getvalue()


def _create_role(ctx, iam, name: str, statements: list) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{name}", arn), (
        f"CreateRole returned an ARN of an unexpected shape: {arn!r}"
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="relay",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="relay"), "NoSuchEntity"
    ))
    return arn


def _create_function(ctx, lam, name: str, role_arn: str, layer_arn: str, profile: str) -> None:
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Architectures=["x86_64"],
                Handler="relay.handler",
                Role=role_arn,
                Code={"ZipFile": _relay_zip()},
                Layers=[layer_arn],
                Timeout=120,
                MemorySize=256,
                Environment={"Variables": {"AWS_CLOUDEXTENSIONS_PROFILE": profile}},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by Lambda yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert re.fullmatch(rf"arn:aws[a-z-]*:lambda:{ctx.region}:{ctx.account}:function:{name}", arn), (
        f"CreateFunction returned an ARN of an unexpected shape: {arn!r}"
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + min(180.0, ctx.time_left() - 60)
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf["State"] == "Active":
            return
        assert conf["State"] == "Pending", f"function reached {conf['State']!r}: {conf!r}"
        assert time.monotonic() < deadline, "function stayed Pending"
        time.sleep(2)


def _relay(lam, name: str, requests: list) -> list:
    out = lam.invoke(FunctionName=name, Payload=json.dumps({"requests": requests}).encode())
    payload = out["Payload"].read().decode()
    assert "FunctionError" not in out, f"the relay function failed: {payload[:600]!r}"
    answers = json.loads(payload)
    assert len(answers) == len(requests), f"relay returned {len(answers)} answers: {answers!r}"
    return answers


def _refusal(answer: dict) -> tuple:
    """The (status, error type, __type, reason, message, fieldConstraint) of a refused request."""
    assert answer["status"] != 200, f"the extension served a request it should refuse: {answer!r}"
    body = json.loads(answer["body"])
    errors = body.get("errors")
    assert isinstance(errors, list) and len(errors) == 1, f"expected one error entry: {body!r}"
    return (answer["status"], answer["errorType"], body.get("__type"), body.get("reason"),
            body.get("message"), errors[0].get("fieldConstraint"))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """GetFlag evaluates a variant rule against a context of 100 entries, a 1024-character key or a
    1024-character value, and refuses a context of 101 entries or with a 1025-character value.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/cloud-extensions-ext-appconfig-errors.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ssm = ctx.client("ssm")
    appconfig = ctx.client("appconfig")
    cx = ctx.client("cloudextensions")

    stem = ctx.unique_name("sim2real-acx-")
    label = ctx.unique_name("gold-")
    flags = {
        "version": "1",
        "flags": {"tier_gate": {"name": "tier_gate",
                                "attributes": {"label": {"constraints": {"type": "string"}}}}},
        "values": {"tier_gate": {"_variants": [
            {"name": "gold", "rule": '(eq $tier "gold")', "enabled": True,
             "attributeValues": {"label": label}},
            {"name": "standard", "enabled": False, "attributeValues": {"label": "standard"}},
        ]}},
    }

    app_id = appconfig.create_application(Name=stem, Tags={"sim2real": CHECK})["Id"]
    assert re.fullmatch(r"[a-z0-9]{4,7}", app_id), f"application id shape: {app_id!r}"
    ctx.on_cleanup(_teardown(lambda: appconfig.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    env_id = appconfig.create_environment(
        ApplicationId=app_id, Name="ctx-bounds", Tags={"sim2real": CHECK}
    )["Id"]
    assert re.fullmatch(r"[a-z0-9]{4,7}", env_id), f"environment id shape: {env_id!r}"
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_environment(
            ApplicationId=app_id, EnvironmentId=env_id, DeletionProtectionCheck="BYPASS"
        ),
        "ResourceNotFoundException",
    ))
    cfg_id = appconfig.create_configuration_profile(
        ApplicationId=app_id, Name="tier-flags", LocationUri="hosted",
        Type="AWS.AppConfig.FeatureFlags", Tags={"sim2real": CHECK},
    )["Id"]
    assert re.fullmatch(r"[a-z0-9]{4,7}", cfg_id), f"configuration profile id shape: {cfg_id!r}"
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_configuration_profile(
            ApplicationId=app_id, ConfigurationProfileId=cfg_id, DeletionProtectionCheck="BYPASS"
        ),
        "ResourceNotFoundException",
    ))
    version = appconfig.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cfg_id, Content=json.dumps(flags).encode(),
        ContentType="application/json",
    )["VersionNumber"]
    assert version == 1, f"first hosted version number was {version!r}"
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=cfg_id, VersionNumber=version
        ),
        "ResourceNotFoundException",
    ))
    strategy_id = appconfig.create_deployment_strategy(
        Name=stem + "-now", DeploymentDurationInMinutes=0, FinalBakeTimeInMinutes=0,
        GrowthFactor=100, GrowthType="LINEAR", ReplicateTo="NONE", Tags={"sim2real": CHECK},
    )["Id"]
    assert re.fullmatch(r"[a-z0-9]{4,7}", strategy_id), f"strategy id shape: {strategy_id!r}"
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_deployment_strategy(DeploymentStrategyId=strategy_id),
        "ResourceNotFoundException",
    ))
    number = appconfig.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy_id,
        ConfigurationProfileId=cfg_id, ConfigurationVersion=str(version),
        Tags={"sim2real": CHECK},
    )["DeploymentNumber"]
    deadline = time.monotonic() + min(120.0, ctx.time_left() - 120)
    while True:
        state = appconfig.get_deployment(
            ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number
        )["State"]
        if state == "COMPLETE":
            break
        assert state in ("DEPLOYING", "BAKING", "VALIDATING"), f"deployment reached {state!r}"
        assert time.monotonic() < deadline, f"deployment still {state!r}"
        time.sleep(2)

    role = stem + "-fn"
    app_arn = f"arn:aws:appconfig:{ctx.region}:{ctx.account}:application/{app_id}"
    role_arn = _create_role(ctx, iam, role, [
        {"Effect": "Allow", "Action": "cloudextensions:SyncState", "Resource": "*"},
        {"Effect": "Allow",
         "Action": ["appconfig:StartConfigurationSession", "appconfig:GetLatestConfiguration"],
         "Resource": f"{app_arn}/environment/{env_id}/configuration/{cfg_id}"},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{role}:*"},
    ])

    profile = cx.create_profile(
        name=stem,
        extensionDefaults={"interfaceDefaults": {"http": {"authentication": {"none": True}}}},
        tags={"sim2real": CHECK},
    )
    assert re.fullmatch(r"[a-z0-9]{10,63}", profile["id"]), f"profile id shape: {profile['id']!r}"
    ctx.on_cleanup(_teardown(lambda: cx.delete_profile(identifier=stem),
                             "ResourceNotFoundException"))
    entry = cx.create_profile_entry(
        profileIdentifier=stem, extensionIdentifier="aws:appconfig",
        versionPolicy={"updateStrategy": "AUTOMATIC", "versionSelector": "1.x.x"},
        approve=["appconfigdata"], tags={"sim2real": CHECK},
    )
    assert re.fullmatch(r"[a-z0-9]{10,63}", entry["id"]), f"entry id shape: {entry['id']!r}"
    ctx.on_cleanup(_teardown(
        lambda: cx.delete_profile_entry(profileIdentifier=stem, identifier=entry["id"]),
        "ResourceNotFoundException",
    ))

    layer_arn = ssm.get_parameter(Name=_LAYER_PARAMETER)["Parameter"]["Value"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:lambda:{ctx.region}:\d{{12}}:layer:[\w-]+:\d+", layer_arn), (
        f"the public layer parameter holds an unexpected value shape: {layer_arn!r}"
    )
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{role}"))
    _create_function(ctx, lam, role, role_arn, layer_arn, stem)

    flag = {"application": stem, "environment": "ctx-bounds", "configuration": "tier-flags",
            "flag": "tier_gate"}
    hundred = {"tier": "gold", **{f"filler{i:02d}": str(i) for i in range(99)}}
    accepted = [
        {"tier": "gold"},
        hundred,
        {"tier": "gold", "k" * 1024: "long key"},
        {"tier": "gold", "note": "v" * 1024},
    ]
    refused = [
        ({**hundred, "filler99": "99"}, "context",
         "1 validation error: context length must be at most 100",
         {"length": {"max": 100, "tested": 101}}),
        ({"tier": "gold", "note": "v" * 1025}, "context[note]",
         "1 validation error: context[note] length must be at most 1024",
         {"length": {"max": 1024, "tested": 1025}}),
    ]
    requests = [{"operation": "GetFlag", "params": flag}]
    requests += [{"operation": "GetFlag", "params": {**flag, "context": c}} for c in accepted]
    requests += [{"operation": "GetFlag", "params": {**flag, "context": c}} for c, *_ in refused]
    requests.append({"operation": "GetFlag", "params": {**flag, "context": {"tier": "gold"}}})
    answers = _relay(lam, role, requests)

    plain = answers[0]
    assert plain["status"] == 200, f"GetFlag without context was not served: {plain!r}"
    # A disabled variant is served without its attributes.
    assert json.loads(plain["body"]) == {"enabled": False, "variant": "standard"}, (
        f"without context the default variant should answer: {plain!r}"
    )

    served = answers[1:1 + len(accepted)] + [answers[-1]]
    for context, answer in zip(accepted + [{"tier": "gold"}], served):
        assert answer["status"] == 200, f"context of {len(context)} entries refused: {answer!r}"
        assert json.loads(answer["body"]) == {
            "enabled": True, "variant": "gold", "attributes": {"label": {"string": label}},
        }, f"context of {len(context)} entries did not select the gold variant: {answer!r}"

    expected = [
        (400, "ValidationException", "ValidationException", "FIELD_VALIDATION_FAILED", message,
         {"constraint": constraint, "field": field})
        for _context, field, message, constraint in refused
    ]
    got = [_refusal(answer) for answer in answers[1 + len(accepted):-1]]
    assert got == expected, f"refusals of the over-bound contexts: {got!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
