"""in-place-identifier-fix-reaches-appconfig-only-once-all-three-are-real."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "in-place-identifier-fix-reaches-appconfig-only-once-all-three-are-real"
GROUP = "environment-fidelity"
SERVICES = ["appconfig", "iam", "lambda"]

_TAGS = {"sim2real:managed": "true", "sim2real": "lambda-appconfig-fix"}
_TAGLIST = [{"Key": k, "Value": v} for k, v in _TAGS.items()]
_V1_BYTES = b'{"useNewBackend": true}'
_DEFAULT_ANSWER = {"useNewBackend": False}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A function whose AppConfig identifiers are logical-id-shaped falls back with
    ResourceNotFoundException; UpdateFunctionConfiguration fixing the application and profile but
    not the environment still falls back, and fixing all three serves the deployed document.
    """
    ac = ctx.client("appconfig")
    lam = ctx.client("lambda")
    app_name = ctx.unique_name("sim2real-acfix-app-")
    app_id = ac.create_application(Name=app_name, Tags=_TAGS)["Id"]
    ctx.on_cleanup(lambda: _purge_application(ac, app_id))
    env_name = ctx.unique_name("sim2real-acfix-env-")
    env_id = ac.create_environment(ApplicationId=app_id, Name=env_name, Tags=_TAGS)["Id"]
    cp_name = ctx.unique_name("sim2real-acfix-cp-")
    cp_id = ac.create_configuration_profile(ApplicationId=app_id, Name=cp_name, LocationUri="hosted",
                                            Type="AWS.Freeform", Tags=_TAGS)["Id"]
    version = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id, Content=_V1_BYTES,
        ContentType="application/json")["VersionNumber"]
    done = _deploy(ctx, ac, app_id, env_id, cp_id, version)
    assert done["State"] == "COMPLETE", f"the deployment ended {done['State']!r}, expected COMPLETE"

    broken = {"APP_CONFIG_APPLICATION": _logical_id_shaped(app_name),
              "APP_CONFIG_ENVIRONMENT": _logical_id_shaped(env_name),
              "APP_CONFIG_CONFIGURATION": _logical_id_shaped(cp_name)}
    role = _make_role(ctx)
    fn = _create_function(ctx, lam, role, broken)
    bad = _invoke_until(lam, fn, lambda a: a.get("code") == "ResourceNotFoundException",
                        "the logical-id-shaped identifiers to be refused as not found")
    assert (bad["source"], bad["config"]) == ("default", _DEFAULT_ANSWER), f"the broken answer is {bad!r}"

    partial = dict(broken, APP_CONFIG_APPLICATION=app_id, APP_CONFIG_CONFIGURATION=cp_id)
    _update_environment(lam, fn, partial)
    still = _invoke(lam, fn)
    got = (still["source"], still.get("code"), still["config"])
    assert got == ("default", "ResourceNotFoundException", _DEFAULT_ANSWER), (
        f"with only the environment still wrong the handler answered {got!r}"
    )

    fixed = dict(partial, APP_CONFIG_ENVIRONMENT=env_id)
    _update_environment(lam, fn, fixed)
    ok = _invoke_until(lam, fn, lambda a: a.get("source") == "appconfig",
                       "the fixed identifiers to reach the deployed configuration")
    assert ok["config"] == json.loads(_V1_BYTES), f"the fixed function received {ok['config']!r}"


# ===== helpers =====
_TERMINAL_DEPLOYMENT = ("COMPLETE", "ROLLED_BACK", "REVERTED")
#: Bound on IAM propagation for a fresh execution role and the data plane's release lag.
_INVOKE_TIMEOUT_S = 240
_FN_CREATE_TIMEOUT_S = 240

_HANDLER_SRC = """
import json, os, boto3

_ACD = boto3.client("appconfigdata")


def handler(event, context):
    try:
        token = _ACD.start_configuration_session(
            ApplicationIdentifier=os.environ["APP_CONFIG_APPLICATION"],
            EnvironmentIdentifier=os.environ["APP_CONFIG_ENVIRONMENT"],
            ConfigurationProfileIdentifier=os.environ["APP_CONFIG_CONFIGURATION"],
        )["InitialConfigurationToken"]
        body = _ACD.get_latest_configuration(ConfigurationToken=token)["Configuration"].read()
        return {"source": "appconfig", "config": json.loads(body or b"{}")}
    except Exception as exc:
        return {"source": "default",
                "code": getattr(exc, "response", {}).get("Error", {}).get("Code"),
                "config": {"useNewBackend": False}}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(probe, predicate, *, timeout_s=180.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _items(pages):
    return [item for page in pages for item in page.get("Items", [])]


def _purge_application(ac, app_id: str) -> None:
    """Delete the application bottom-up: versions, profiles, environments, then the application."""
    try:
        environments = _items(ac.get_paginator("list_environments").paginate(ApplicationId=app_id))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for profile in _items(ac.get_paginator("list_configuration_profiles").paginate(
            ApplicationId=app_id)):
        for version in _items(ac.get_paginator("list_hosted_configuration_versions").paginate(
                ApplicationId=app_id, ConfigurationProfileId=profile["Id"])):
            ac.delete_hosted_configuration_version(
                ApplicationId=app_id, ConfigurationProfileId=profile["Id"],
                VersionNumber=version["VersionNumber"])
        ac.delete_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=profile["Id"],
                                        DeletionProtectionCheck="BYPASS")
    for env in environments:
        ac.delete_environment(ApplicationId=app_id, EnvironmentId=env["Id"],
                              DeletionProtectionCheck="BYPASS")
    ac.delete_application(ApplicationId=app_id)


def _deploy(ctx, ac, app_id, env_id, cp_id, version) -> dict:
    """Deploy all at once through a strategy of the check's own; poll to a terminal state."""
    ds_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-acfix-ds-"), DeploymentDurationInMinutes=0, GrowthFactor=100,
        GrowthType="LINEAR", FinalBakeTimeInMinutes=0, ReplicateTo="NONE", Tags=_TAGS)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=ds_id),
                             "ResourceNotFoundException"))
    number = ac.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=ds_id,
        ConfigurationProfileId=cp_id, ConfigurationVersion=str(version), Tags=_TAGS,
    )["DeploymentNumber"]
    return _poll(lambda: ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id,
                                           DeploymentNumber=number),
                 lambda d: d["State"] in _TERMINAL_DEPLOYMENT,
                 description=f"deployment {number} reached a terminal state")


def _logical_id_shaped(stem: str) -> str:
    """A CloudFormation-logical-id-shaped string built from this check's own name."""
    alnum = "".join(ch for ch in stem if ch.isalnum())
    return f"{alnum}Application{uuid.uuid4().hex[:8].upper()}"


def _zip_handler(src: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("handler.py", src)
    return buf.getvalue()


def _make_role(ctx) -> str:
    """A Lambda execution role that may log and read AppConfig."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-acfix-role-")
    arn = iam.create_role(RoleName=name, Tags=_TAGLIST, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": "*",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]},
            {"Effect": "Allow", "Resource": "*",
             "Action": ["appconfig:GetLatestConfiguration", "appconfig:StartConfigurationSession"]},
        ]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                             "NoSuchEntity"))
    return arn


def _create_function(ctx, lam, role_arn: str, env_vars: dict) -> str:
    """Create the handler, retrying only while Lambda cannot yet assume the fresh role."""
    name = ctx.unique_name("sim2real-acfix-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{name}"))
    deadline = time.monotonic() + _FN_CREATE_TIMEOUT_S
    while True:
        try:
            lam.create_function(FunctionName=name, Runtime="python3.12", Role=role_arn,
                                Handler="handler.handler", Code={"ZipFile": _zip_handler(_HANDLER_SRC)},
                                Environment={"Variables": env_vars}, Timeout=30, Tags=_TAGS)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" \
                    or time.monotonic() > deadline:
                raise
            time.sleep(5.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    return name


def _update_environment(lam, name: str, env_vars: dict) -> None:
    """Replace the variables, wait for the update to apply, and read them back independently."""
    lam.update_function_configuration(FunctionName=name, Environment={"Variables": env_vars})
    lam.get_waiter("function_updated_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    got = lam.get_function_configuration(FunctionName=name)["Environment"]["Variables"]
    assert got == env_vars, f"after the update the function holds {sorted(got)!r} with other values"


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group `name` until `reads` consecutive reads find it absent; raise otherwise."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            _teardown(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _invoke(lam, name: str) -> dict:
    """One synchronous invoke; the handler catches its own AppConfig failure."""
    resp = lam.invoke(FunctionName=name, Payload=b'{"probe": "sim2real"}')
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"the invoke answered {resp['StatusCode']!r} with FunctionError {resp.get('FunctionError')!r}"
    )
    return json.loads(resp["Payload"].read())


def _invoke_until(lam, name: str, predicate, description: str) -> dict:
    """Invoke until the answer satisfies `predicate`, bounded; covers IAM propagation only."""
    deadline = time.monotonic() + _INVOKE_TIMEOUT_S
    last = None
    while time.monotonic() < deadline:
        last = _invoke(lam, name)
        if predicate(last):
            return last
        time.sleep(5.0)
    raise AssertionError(f"{description} never held within {_INVOKE_TIMEOUT_S}s; last {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
