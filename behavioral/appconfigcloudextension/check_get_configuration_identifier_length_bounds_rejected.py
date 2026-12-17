"""get-configuration-identifier-length-bounds-rejected."""
from __future__ import annotations

import base64
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-configuration-identifier-length-bounds-rejected"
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


def _padded(prefix: str, length: int) -> str:
    """A name of exactly ``length`` characters that starts with the run-unique ``prefix``."""
    return (prefix + "-" + "n" * length)[:length]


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
    """GetConfiguration serves an application and environment named with 64 characters and a profile
    named with 128, and refuses each identifier one character longer or empty with a field error.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/cloud-extensions-ext-appconfig-errors.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ssm = ctx.client("ssm")
    appconfig = ctx.client("appconfig")
    cx = ctx.client("cloudextensions")

    stem = ctx.unique_name("sim2real-acx-")
    app_name = _padded(stem + "-app", 64)
    env_name = _padded(stem + "-env", 64)
    cfg_name = _padded(stem + "-cfg", 128)
    marker = ctx.unique_name("served-")
    content = json.dumps({"marker": marker, "limit": 64}).encode()

    app_id = appconfig.create_application(Name=app_name, Tags={"sim2real": CHECK})["Id"]
    assert re.fullmatch(r"[a-z0-9]{4,7}", app_id), f"application id shape: {app_id!r}"
    ctx.on_cleanup(_teardown(lambda: appconfig.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    env_id = appconfig.create_environment(
        ApplicationId=app_id, Name=env_name, Tags={"sim2real": CHECK}
    )["Id"]
    assert re.fullmatch(r"[a-z0-9]{4,7}", env_id), f"environment id shape: {env_id!r}"
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_environment(
            ApplicationId=app_id, EnvironmentId=env_id, DeletionProtectionCheck="BYPASS"
        ),
        "ResourceNotFoundException",
    ))
    cfg_id = appconfig.create_configuration_profile(
        ApplicationId=app_id, Name=cfg_name, LocationUri="hosted", Type="AWS.Freeform",
        Tags={"sim2real": CHECK},
    )["Id"]
    assert re.fullmatch(r"[a-z0-9]{4,7}", cfg_id), f"configuration profile id shape: {cfg_id!r}"
    ctx.on_cleanup(_teardown(
        lambda: appconfig.delete_configuration_profile(
            ApplicationId=app_id, ConfigurationProfileId=cfg_id, DeletionProtectionCheck="BYPASS"
        ),
        "ResourceNotFoundException",
    ))
    version = appconfig.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cfg_id, Content=content,
        ContentType="application/json", VersionLabel="bounds-v1",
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

    at_limit = {"application": app_name, "environment": env_name, "configuration": cfg_name}
    breaks = [
        ("application", app_name + "n", 64),
        ("environment", env_name + "n", 64),
        ("configuration", cfg_name + "n", 128),
        ("application", "", 64),
        ("environment", "", 64),
        ("configuration", "", 128),
    ]
    requests = [{"operation": "GetConfiguration", "params": at_limit}]
    requests += [
        {"operation": "GetConfiguration", "params": {**at_limit, field: value}}
        for field, value, _longest in breaks
    ]
    requests.append({"operation": "GetConfiguration", "params": at_limit})
    answers = _relay(lam, role, requests)

    for label, answer in (("first", answers[0]), ("last", answers[-1])):
        assert answer["status"] == 200, f"{label} at-limit read was not served: {answer!r}"
        served = json.loads(answer["body"])
        assert base64.b64decode(served["content"]) == content, (
            f"{label} at-limit read returned other content: {served!r}"
        )
        assert served["contentType"] == "application/json", f"contentType: {served!r}"
        assert served["versionLabel"] == "bounds-v1", f"versionLabel: {served!r}"
        assert isinstance(served["revision"], str) and served["revision"], f"revision: {served!r}"
    assert json.loads(answers[0]["body"])["revision"] == json.loads(answers[-1]["body"])["revision"], (
        f"the revision moved across refused reads: {answers[0]!r} then {answers[-1]!r}"
    )

    for (field, value, longest), answer in zip(breaks, answers[1:-1]):
        got = _refusal(answer)
        assert got == (
            400, "ValidationException", "ValidationException", "FIELD_VALIDATION_FAILED",
            f"1 validation error: {field} length must be from 1 to {longest}",
            {"constraint": {"length": {"max": longest, "min": 1, "tested": len(value)}},
             "field": field},
        ), f"{field} of {len(value)} characters: {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
