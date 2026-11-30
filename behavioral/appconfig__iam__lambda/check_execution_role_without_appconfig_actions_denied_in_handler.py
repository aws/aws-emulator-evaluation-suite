"""execution-role-without-appconfig-actions-denied-in-handler."""
from __future__ import annotations

import io
import json
import subprocess
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execution-role-without-appconfig-actions-denied-in-handler"
GROUP = "authorization"
SERVICES = ['appconfig', 'iam', 'lambda']

_TAGS = {"sim2real:managed": "true", "sim2real": "lambda-appconfig-role-denied"}
_TAGLIST = [{"Key": k, "Value": v} for k, v in _TAGS.items()]

#: Two byte-exact documents, so serving the deployed version is distinguishable from serving any.
_V1_BYTES = b'{"useNewBackend": true}'
_V2_BYTES = b'{"useNewBackend": false}'

#: The value a handler that cannot reach AppConfig falls back to.
_DEFAULT_ANSWER = {"useNewBackend": False}


def _poll_until(probe, predicate, *, timeout_s=180.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(value); raise on the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


_TERMINAL_DEPLOYMENT = ("COMPLETE", "ROLLED_BACK", "REVERTED")


def _items(pages):
    """Flatten an AppConfig paginator's pages."""
    return [item for page in pages for item in page.get("Items", [])]


def _purge_application(ctx, ac, app_id, timeout_s=240.0):
    """Delete an application and everything beneath it, bottom-up.

    AppConfig refuses to delete parents with children, and deletion protection needs BYPASS.
    """
    try:
        environments = _items(ac.get_paginator("list_environments").paginate(
            ApplicationId=app_id))
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
            return
        raise
    for env in environments:
        deadline = time.monotonic() + timeout_s
        for dep in _items(ac.get_paginator("list_deployments").paginate(
                ApplicationId=app_id, EnvironmentId=env["Id"])):
            if dep.get("State") in _TERMINAL_DEPLOYMENT:
                continue
            try:
                ac.stop_deployment(ApplicationId=app_id, EnvironmentId=env["Id"],
                                   DeploymentNumber=dep["DeploymentNumber"])
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") not in (
                        "BadRequestException", "ResourceNotFoundException"):
                    raise
        state = None
        while time.monotonic() < deadline:
            state = ac.get_environment(ApplicationId=app_id,
                                       EnvironmentId=env["Id"]).get("State")
            if state not in ("Deploying", "RollingBack"):
                break
            time.sleep(2.0)
    for profile in _items(ac.get_paginator("list_configuration_profiles").paginate(
            ApplicationId=app_id)):
        for version in _items(ac.get_paginator("list_hosted_configuration_versions").paginate(
                ApplicationId=app_id, ConfigurationProfileId=profile["Id"])):
            ac.delete_hosted_configuration_version(
                ApplicationId=app_id, ConfigurationProfileId=profile["Id"],
                VersionNumber=version["VersionNumber"])
        ac.delete_configuration_profile(ApplicationId=app_id,
                                        ConfigurationProfileId=profile["Id"],
                                        DeletionProtectionCheck="BYPASS")
    for env in _items(ac.get_paginator("list_environments").paginate(ApplicationId=app_id)):
        ac.delete_environment(ApplicationId=app_id, EnvironmentId=env["Id"],
                              DeletionProtectionCheck="BYPASS")
    ac.delete_application(ApplicationId=app_id)


def _new_application(ctx, ac):
    """One application, with its whole-subtree teardown registered before anything is put in it."""
    name = ctx.unique_name("sim2real-scn-app-")
    app_id = ac.create_application(Name=name, Description="carved from a sim2real estate",
                                   Tags=_TAGS)["Id"]
    ctx.on_cleanup(lambda: _purge_application(ctx, ac, app_id))
    return name, app_id


def _all_at_once_strategy(ctx, ac):
    """A 0-minute / 0-bake / 100%-growth strategy; the default ramps over 20 min with a 10-min bake."""
    ds_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-scn-ds-"), DeploymentDurationInMinutes=0, GrowthFactor=100,
        GrowthType="LINEAR", FinalBakeTimeInMinutes=0, ReplicateTo="NONE", Tags=_TAGS)["Id"]
    ctx.on_cleanup(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=ds_id))
    return ds_id


def _deploy(ctx, ac, app_id, env_id, ds_id, cp_id, version):
    """Start one deployment and poll it to a terminal state; return the get_deployment response."""
    number = ac.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=ds_id,
        ConfigurationProfileId=cp_id, ConfigurationVersion=str(version), Tags=_TAGS,
    )["DeploymentNumber"]
    return _poll_until(
        lambda: ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id,
                                 DeploymentNumber=number),
        lambda d: d["State"] in _TERMINAL_DEPLOYMENT,
        description=f"deployment {number} reached a terminal state")


_RELEASE_LAG_TIMEOUT_S = 120


def _open_session(acd, app, env, cp) -> str:
    """A fresh configuration session token, polled through the release lag.

    The data plane can answer ResourceNotFoundException briefly after a deployment is COMPLETE.
    """
    deadline = time.monotonic() + _RELEASE_LAG_TIMEOUT_S
    last = None
    while time.monotonic() < deadline:
        try:
            return acd.start_configuration_session(
                ApplicationIdentifier=app, EnvironmentIdentifier=env,
                ConfigurationProfileIdentifier=cp)["InitialConfigurationToken"]
        except ClientError as exc:
            last = exc.response.get("Error", {})
            if last.get("Code") != "ResourceNotFoundException":
                raise
            time.sleep(3.0)
    raise AssertionError(
        f"no configuration session opened within {_RELEASE_LAG_TIMEOUT_S}s of the deployment "
        f"completing; last error {last!r}"
    )


def _serve(acd, app, env, cp) -> bytes:
    """The bytes the data plane currently serves, through one fresh session."""
    return acd.get_latest_configuration(
        ConfigurationToken=_open_session(acd, app, env, cp))["Configuration"].read()


#: The handler reports where its answer came from, so a silent fallback is observable outside.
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


def _zip_handler(src: str) -> bytes:
    """One-file deployment package built in memory."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("handler.py", src)
    return buf.getvalue()


def _make_role(ctx, iam, statements):
    """One Lambda execution role with one inline policy; cleanups registered LIFO."""
    name = ctx.unique_name("sim2real-scn-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=_TAGLIST,
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    iam.put_role_policy(RoleName=name, PolicyName="inline",
                        PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                   "Statement": statements}))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"))
    return arn


_LOG_STATEMENT = {"Effect": "Allow",
                  "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                  "Resource": "*"}
_APPCONFIG_ACTIONS = ["appconfig:GetConfiguration", "appconfig:GetLatestConfiguration",
                      "appconfig:StartConfigurationSession"]

_FN_CREATE_TIMEOUT_S = 240


def _create_function(ctx, lam, role_arn, env_vars, *, layers=None):
    """Create the inline-source handler, retrying while a fresh role is not yet assumable by Lambda
    (create_function fails InvalidParameterValueException until IAM propagates).
    """
    name = ctx.unique_name("sim2real-scn-fn-")
    kwargs = dict(FunctionName=name, Runtime="python3.12", Role=role_arn,
                  Handler="handler.handler", Code={"ZipFile": _zip_handler(_HANDLER_SRC)},
                  Environment={"Variables": env_vars}, Timeout=30, Tags=_TAGS)
    if layers:
        kwargs["Layers"] = layers
    deadline = time.monotonic() + _FN_CREATE_TIMEOUT_S
    last = None
    while time.monotonic() < deadline:
        try:
            lam.create_function(**kwargs)
            # Cleanup is LIFO: the function is deleted before its log group, or the group returns.
            ctx.on_cleanup(lambda: _reap_log_group(ctx, f"/aws/lambda/{name}"))
            ctx.on_cleanup(lambda: lam.delete_function(FunctionName=name))
            lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
            return name
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "InvalidParameterValueException":
                raise
            last = exc.response.get("Error", {})
            time.sleep(5.0)
    raise AssertionError(
        f"no Lambda became creatable within {_FN_CREATE_TIMEOUT_S}s; last error {last!r}"
    )


def _reap_log_group(ctx, name: str, *, rounds: int = 4) -> int:
    """Delete a log group until it stays gone; return 0, or raise when it keeps reappearing.

    delete_function leaves /aws/lambda/<fn>, and a buffered stream can flush and recreate it.
    """
    logs = ctx.client("logs")
    for _ in range(rounds):
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                raise RuntimeError(f"could not delete log group {name}: {exc}") from exc
        time.sleep(2.0)
        for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name):
            if any(g["logGroupName"] == name for g in page.get("logGroups") or []):
                break
        else:
            return 0
    raise RuntimeError(f"log group {name} kept reappearing after {rounds} delete rounds")


_INVOKE_TIMEOUT_S = 240


def _invoke_until(lam, name, predicate, *, description="the expected answer"):
    """Invoke until the handler's answer satisfies `predicate`, bounded: a freshly attached
    inline policy is not effective at once, and no API reports when it becomes so.
    """
    deadline = time.monotonic() + _INVOKE_TIMEOUT_S
    last = None
    while time.monotonic() < deadline:
        resp = lam.invoke(FunctionName=name, Payload=b'{"probe": "sim2real"}')
        assert resp["StatusCode"] == 200, (
            f"a synchronous invoke answers HTTP 200, got {resp['StatusCode']!r}"
        )
        assert "FunctionError" not in resp, (
            f"the handler catches its own AppConfig failure, so no invocation may report "
            f"FunctionError; got {resp['FunctionError']!r}"
        )
        last = json.loads(resp["Payload"].read())
        if predicate(last):
            return last
        time.sleep(5.0)
    raise AssertionError(
        f"{description} never held within {_INVOKE_TIMEOUT_S}s; last answer {last!r}"
    )


@tags('axis:rejection', 'concern:negative-classes', 'dp:api', 'plane:data')
def run(ctx) -> None:
    """A handler whose execution role omits the three AppConfig actions gets AccessDeniedException
    (not ResourceNotFoundException) and returns its default; the same code under a granting role
    returns the deployed configuration.
    """
    ac = ctx.client("appconfig")
    acd = ctx.client("appconfigdata")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    _, app_id = _new_application(ctx, ac)
    env_id = ac.create_environment(ApplicationId=app_id,
                                   Name=ctx.unique_name("sim2real-scn-env-"), Tags=_TAGS)["Id"]
    cp_id = ac.create_configuration_profile(ApplicationId=app_id,
                                            Name=ctx.unique_name("sim2real-scn-cp-"),
                                            LocationUri="hosted", Type="AWS.Freeform",
                                            Tags=_TAGS)["Id"]
    ds_id = _all_at_once_strategy(ctx, ac)
    version = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id, Content=_V1_BYTES,
        ContentType="application/json")["VersionNumber"]
    done = _deploy(ctx, ac, app_id, env_id, ds_id, cp_id, version)
    assert done["State"] == "COMPLETE", f"the deployment must complete, got {done['State']!r}"

    env_vars = {"APP_CONFIG_APPLICATION": app_id, "APP_CONFIG_ENVIRONMENT": env_id,
                "APP_CONFIG_CONFIGURATION": cp_id, "STAGE": "beta"}
    # The two roles differ in exactly the three AppConfig statements.
    granted = _make_role(ctx, iam, [_LOG_STATEMENT,
                                    {"Effect": "Allow", "Action": _APPCONFIG_ACTIONS,
                                     "Resource": "*"}])
    denied = _make_role(ctx, iam, [_LOG_STATEMENT])
    permitted_fn = _create_function(ctx, lam, granted, dict(env_vars))
    denied_fn = _create_function(ctx, lam, denied, dict(env_vars))

    granted_name = granted.rsplit("/", 1)[-1]
    doc = iam.get_role_policy(RoleName=granted_name, PolicyName="inline")["PolicyDocument"]
    actions = sorted(a for st in doc["Statement"] for a in
                     (st["Action"] if isinstance(st["Action"], list) else [st["Action"]])
                     if a.startswith("appconfig:"))
    assert actions == sorted(_APPCONFIG_ACTIONS), (
        f"the granted role's inline policy must carry exactly the three AppConfig actions, got "
        f"{actions!r}"
    )
    denied_name = denied.rsplit("/", 1)[-1]
    denied_doc = iam.get_role_policy(RoleName=denied_name, PolicyName="inline")["PolicyDocument"]
    denied_actions = [a for st in denied_doc["Statement"] for a in
                      (st["Action"] if isinstance(st["Action"], list) else [st["Action"]])
                      if a.startswith("appconfig:")]
    assert denied_actions == [], (
        f"the sibling role must grant no AppConfig action at all, got {denied_actions!r}"
    )

    ok = _invoke_until(lam, permitted_fn, lambda a: a.get("source") == "appconfig",
                       description="the permitted function reads AppConfig")
    assert ok["config"] == json.loads(_V1_BYTES), (
        f"the permitted function must receive the deployed document, got {ok!r}"
    )

    bad = _invoke_until(lam, denied_fn, lambda a: a.get("source") == "default",
                        description="the under-privileged function is denied")
    assert bad["code"] == "AccessDeniedException", (
        f"a role with no AppConfig actions must be denied AccessDeniedException — not "
        f"ResourceNotFoundException, which is what a wrong identifier gives; got {bad!r}"
    )
    assert bad["config"] == _DEFAULT_ANSWER, (
        f"the denied function must fall back to its default, got {bad['config']!r}"
    )
    assert bad["config"] != ok["config"], (
        f"the denied and permitted functions must not agree, got {bad['config']!r} for both"
    )
    # The denial is the principal's, not the resource's: an authorized caller still gets the bytes.
    assert _serve(acd, app_id, env_id, cp_id) == _V1_BYTES, (
        f"the configuration must still be servable to an authorized caller, got "
        f"{_serve(acd, app_id, env_id, cp_id)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
