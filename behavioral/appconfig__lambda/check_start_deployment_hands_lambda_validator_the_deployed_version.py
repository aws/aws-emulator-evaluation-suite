"""start-deployment-hands-lambda-validator-the-deployed-version."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-deployment-hands-lambda-validator-the-deployed-version"
GROUP = "validators"
SERVICES = ["appconfig", "lambda"]

_MARK = {"sim2real": CHECK}
_ID = re.compile(r"[a-z0-9]{4,7}")
# The validator passes ordinary content and, for content asking for it, fails with a message
# naming the event fields it was handed, which StartDeployment relays to its caller.
_VALIDATOR = (
    "import base64, json\n"
    "def handler(event, context):\n"
    "    doc = json.loads(base64.b64decode(event['content']))\n"
    "    if doc.get('echo'):\n"
    "        seen = {k: event.get(k) for k in ('applicationId', 'configurationProfileId', "
    "'configurationVersion', 'uri')}\n"
    "        seen['decoded'] = doc\n"
    "        raise ValueError(json.dumps(seen, sort_keys=True))\n"
)


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a success raises naming its result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _gone_ok(undo, *codes):
    """A teardown that treats only the named not-found codes as already deleted."""

    def inner():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return inner


def _reap_log_group(logs, name, reads=3, pause=2.0, budget=120.0):
    """Delete a log group until several consecutive reads find it absent."""
    deadline = time.monotonic() + budget
    clean = 0
    while clean < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _gone_ok(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget}s")
            time.sleep(pause)


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("validator.py", source)
    return buf.getvalue()


def _make_validator(ctx, lam, iam, logs):
    """The validator function under a fresh trust-only role; returns (name, arn)."""
    role = ctx.unique_name("sim2real-xsvc-acd-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-xsvc-acd-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    code = _zip(_VALIDATOR)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="validator.handler",
                Code={"ZipFile": code},
                Timeout=10,
                Tags=_MARK,
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(
        _gone_ok(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    fn_shape = rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(name)}"
    assert re.fullmatch(fn_shape, arn), (
        f"CreateFunction FunctionArn should be the unqualified ARN of function {name} "
        f"in this account and Region; got {len(arn)} chars"
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name, arn


def _drop_application(ac, app_id):
    """Delete the application's environments, hosted versions and profiles, then the application."""
    for page in ac.get_paginator("list_environments").paginate(ApplicationId=app_id):
        for env in page["Items"]:
            ac.delete_environment(
                ApplicationId=app_id, EnvironmentId=env["Id"], DeletionProtectionCheck="BYPASS"
            )
    for page in ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=app_id):
        for prof in page["Items"]:
            versions = ac.get_paginator("list_hosted_configuration_versions").paginate(
                ApplicationId=app_id, ConfigurationProfileId=prof["Id"]
            )
            for vpage in versions:
                for v in vpage["Items"]:
                    ac.delete_hosted_configuration_version(
                        ApplicationId=app_id,
                        ConfigurationProfileId=prof["Id"],
                        VersionNumber=v["VersionNumber"],
                    )
            ac.delete_configuration_profile(
                ApplicationId=app_id,
                ConfigurationProfileId=prof["Id"],
                DeletionProtectionCheck="BYPASS",
            )
    _gone_ok(lambda: ac.delete_application(ApplicationId=app_id), "ResourceNotFoundException")()


def _hosted(ac, app_id, cp_id, doc):
    return ac.create_hosted_configuration_version(
        ApplicationId=app_id,
        ConfigurationProfileId=cp_id,
        Content=json.dumps(doc, sort_keys=True).encode(),
        ContentType="application/json",
    )["VersionNumber"]


def _deploy(ac, app_id, env_id, cp_id, strategy, version, budget=240.0):
    """Start a deployment and poll it to COMPLETE; any other terminal state fails."""
    for attempt in range(10):
        try:
            number = ac.start_deployment(
                ApplicationId=app_id,
                EnvironmentId=env_id,
                DeploymentStrategyId=strategy,
                ConfigurationProfileId=cp_id,
                ConfigurationVersion=str(version),
                Tags=_MARK,
            )["DeploymentNumber"]
            break
        except ClientError as exc:
            # AppConfig's invoke permission on a new function can take a moment to apply.
            msg = exc.response["Error"]["Message"]
            if "AccessDenied" not in msg and "not authorized" not in msg or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    deadline = time.monotonic() + budget
    while True:
        state = ac.get_deployment(
            ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number
        )["State"]
        if state in ("COMPLETE", "ROLLED_BACK", "REVERTED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {state} after {budget}s")
        time.sleep(2)
    assert state == "COMPLETE", f"deployment of version {version} ended {state!r}, not COMPLETE"
    return number


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """StartDeployment runs the profile's LAMBDA validator on the version being deployed, handing
    it the application, profile, version number and base64 content, and deploys only what passes.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-validators.html
    """
    ac = ctx.client("appconfig")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn_name, fn_arn = _make_validator(ctx, lam, iam, logs)
    lam.add_permission(
        FunctionName=fn_name,
        StatementId="appconfig-validate",
        Action="lambda:InvokeFunction",
        Principal="appconfig.amazonaws.com",
        SourceAccount=ctx.account,
    )

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-acd-app-"), Tags=_MARK)[
        "Id"
    ]
    ctx.on_cleanup(lambda: _drop_application(ac, app_id))
    assert _ID.fullmatch(app_id), f"CreateApplication returned an Id of shape {app_id!r}"
    env_id = ac.create_environment(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-xsvc-acd-env-"), Tags=_MARK
    )["Id"]
    assert _ID.fullmatch(env_id), f"CreateEnvironment returned an Id of shape {env_id!r}"
    cp_id = ac.create_configuration_profile(
        ApplicationId=app_id,
        Name=ctx.unique_name("sim2real-xsvc-acd-cp-"),
        LocationUri="hosted",
        Validators=[{"Type": "LAMBDA", "Content": fn_arn}],
        Tags=_MARK,
    )["Id"]
    assert _ID.fullmatch(cp_id), f"CreateConfigurationProfile returned an Id of shape {cp_id!r}"
    strategy = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-acd-ds-"),
        DeploymentDurationInMinutes=0,
        GrowthFactor=100,
        FinalBakeTimeInMinutes=0,
        ReplicateTo="NONE",
        Tags=_MARK,
    )["Id"]
    ctx.on_cleanup(
        _gone_ok(
            lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy),
            "ResourceNotFoundException",
        )
    )
    assert _ID.fullmatch(strategy), (
        f"CreateDeploymentStrategy returned an Id of shape {strategy!r}"
    )

    v1 = _hosted(ac, app_id, cp_id, {"echo": False, "tier": "bronze"})
    first = _deploy(ac, app_id, env_id, cp_id, strategy, v1)

    probe_doc = {"echo": True, "tier": "silver"}
    v2 = _hosted(ac, app_id, cp_id, probe_doc)
    assert (v1, v2) == (1, 2), f"hosted versions were numbered {(v1, v2)!r}, expected (1, 2)"

    code, message = _refusal(
        lambda: ac.start_deployment(
            ApplicationId=app_id,
            EnvironmentId=env_id,
            DeploymentStrategyId=strategy,
            ConfigurationProfileId=cp_id,
            ConfigurationVersion=str(v2),
            Tags=_MARK,
        )
    )
    # The refusal relays the validator's invocation result: a fixed prefix, then its error
    # payload as JSON, whose errorMessage is the event the validator was handed.
    head, sep, body = message.partition("Payload: ")
    assert (code, head + sep) == (
        "BadRequestException",
        "Function Error: Unhandled, Log Result: null, Payload: ",
    ), f"StartDeployment of the echo version gave {(code, head + sep)!r}"
    payload = json.loads(body)
    handed = {
        "applicationId": app_id,
        "configurationProfileId": cp_id,
        "configurationVersion": str(v2),
        "decoded": probe_doc,
        "uri": "hosted",
    }
    assert payload["errorType"] == "ValueError", (
        f"the relayed validator error has errorType {payload['errorType']!r}"
    )
    assert json.loads(payload["errorMessage"]) == handed, (
        f"the validator was handed {payload['errorMessage']!r}, expected {handed!r}"
    )

    deployed = [
        d["DeploymentNumber"]
        for page in ac.get_paginator("list_deployments").paginate(
            ApplicationId=app_id, EnvironmentId=env_id
        )
        for d in page["Items"]
    ]
    assert deployed == [first], f"the refused version must start no deployment, got {deployed!r}"

    v3 = _hosted(ac, app_id, cp_id, {"echo": False, "tier": "gold"})
    third = _deploy(ac, app_id, env_id, cp_id, strategy, v3)
    latest = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=third)
    assert latest["ConfigurationVersion"] == str(v3), (
        f"the deployment after the refusal carried version {latest['ConfigurationVersion']!r}, "
        f"expected {v3}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
