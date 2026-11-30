"""handler-with-logical-id-identifiers-falls-back-to-default."""
from __future__ import annotations

import io
import json
import subprocess
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "handler-with-logical-id-identifiers-falls-back-to-default"
GROUP = "environment-fidelity"
SERVICES = ['appconfig', 'iam', 'lambda']

_TAGS = {"sim2real:managed": "true", "sim2real": "lambda-appconfig-fallback"}
_TAGLIST = [{"Key": k, "Value": v} for k, v in _TAGS.items()]

#: The deployed configuration. Two byte-exact documents, so "the data plane serves the deployed
#: version" can be told apart from "the data plane serves something".
_V1_BYTES = b'{"useNewBackend": true}'
_V2_BYTES = b'{"useNewBackend": false}'

#: The value a handler that cannot reach AppConfig falls back to. AUTHORED here: such a
#: handler logs "Falling back to default: useNewBackend = false" and returns a stub, and what this
#: reproduces is the SHAPE of that fault (an unreachable identifier, a default answer), not its prose.
_DEFAULT_ANSWER = {"useNewBackend": False}


def _poll_until(probe, predicate, *, timeout_s=180.0, interval_s=2.0, description="condition"):
    """Bounded poll on an OBSERVABLE condition — never a fixed sleep standing in for a wait."""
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
    """Flatten an AppConfig paginator's pages.

    Spelled as `get_paginator(...)` at each call site on purpose: tools/build_manifest reads the
    operation name out of that string constant, so a bound method would drop the List ops.
    """
    return [item for page in pages for item in page.get("Items", [])]


def _purge_application(ctx, ac, app_id, timeout_s=240.0):
    """Delete an application and everything beneath it, bottom-up.

    Registered immediately after `create_application`, because it is the one callable that really
    undoes it: AppConfig refuses to delete an application that still has environments, refuses to
    delete a configuration profile that still has hosted versions, and puts a deletion-protection
    window on environments and profiles that a recent request has touched (this account reports
    `DeletionProtection {'Enabled': True, 'ProtectionPeriodInMinutes': 60}`), which is why the two
    deletes pass `DeletionProtectionCheck="BYPASS"` explicitly.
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
    app_id = ac.create_application(Name=name, Description="sim2real scenario application",
                                   Tags=_TAGS)["Id"]
    ctx.on_cleanup(lambda: _purge_application(ctx, ac, app_id))
    return name, app_id


def _all_at_once_strategy(ctx, ac):
    """A 0-minute / 0-bake / 100%-growth strategy, so a deployment completes at once.

    The default AppConfig strategy ramps over 20 minutes with a 10-minute bake; nothing here polls
    a configuration, so the gradual-rollout safety is pure wall clock.
    """
    ds_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-scn-ds-"), DeploymentDurationInMinutes=0, GrowthFactor=100,
        GrowthType="LINEAR", FinalBakeTimeInMinutes=0, ReplicateTo="NONE", Tags=_TAGS)["Id"]
    ctx.on_cleanup(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=ds_id))
    return ds_id


def _deploy(ctx, ac, app_id, env_id, ds_id, cp_id, version):
    """Start one deployment and poll it to a TERMINAL state; return the get_deployment response."""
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
    """A FRESH configuration session token, polled through the release lag.

    Two measured facts shape this. (1) The appconfigdata data plane lags a deployment reaching
    COMPLETE: the first session opened straight after COMPLETE can still be refused
    `ResourceNotFoundException` with "Deployment not found". (2) A brand-new session every time,
    rather than chaining next-poll tokens, because a token presented before the session's own
    NextPollIntervalInSeconds is refused outright.

    The poll can only remove that race: every caller asserts on the BYTES this session serves, so a
    configuration that never becomes readable still fails the check, and one that serves the wrong
    document fails it with what was actually served.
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


def _logical_id_shaped(stem: str) -> str:
    """A CloudFormation LOGICAL id: a construct path with the punctuation stripped and an
    8-hex-digit suffix. SYNTHESISED from this check's own names — the
    fault is the shape of the identifier, not any particular one.
    """
    alnum = "".join(ch for ch in stem if ch.isalnum())
    return f"{alnum}Application{uuid.uuid4().hex[:8].upper()}"


#: The handler. It reaches AppConfig through the appconfigdata data plane and reports WHERE its
#: answer came from, which is the only way to observe a silent fallback from outside the function.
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
    """One-file deployment package built in memory — no host tooling, no CDK asset."""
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
    """Create the inline-source handler, retrying the wait a carve does not inherit from CFN.

    `create_function` right after `create_role` fails `InvalidParameterValueException: The role
    defined for the function cannot be assumed by Lambda` — a fresh role is not immediately
    assumable and CloudFormation hides that wait, so the bounded retry has to be here.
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
            # ORDER IS LOAD-BEARING. on_cleanup is LIFO, so the group's reap is registered FIRST and
            # pops LAST: the function is deleted before the group, which is the only ordering under
            # which the group can stay deleted.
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


def _reap_log_group(ctx, name: str, *, rounds: int = 4) -> None:
    """Delete a log group and poll for its REAPPEARANCE; raise if it will not stay gone.

    One `delete_log_group` is one ROUND, not a teardown: `delete_function` does not remove
    /aws/lambda/<fn>, and a stream buffered by an invocation that already returned can flush after
    the delete and RECREATE the group.
    """
    logs = ctx.client("logs")
    for _ in range(rounds):
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                raise
        time.sleep(2.0)
        for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name):
            if any(g["logGroupName"] == name for g in page.get("logGroups") or []):
                break
        else:
            return
    raise AssertionError(f"log group {name} kept reappearing after {rounds} delete rounds")


_INVOKE_TIMEOUT_S = 240


def _invoke_until(lam, name, predicate, *, description="the expected answer"):
    """Invoke until the handler's answer satisfies `predicate`, bounded.

    The retry exists for IAM propagation only: a freshly attached inline policy is not effective at
    once, and no API reports when it becomes so. The caller still asserts on the RETURNED value, so
    this can remove the race and never an assertion.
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


@tags('axis:negative-delivery', 'concern:e2e', 'concern:negative-classes', 'dp:api', 'plane:data')
def run(ctx) -> None:
    """Two functions share one role and one deployed configuration and differ only in the shape of
    their three AppConfig identifiers: logical-id-shaped identifiers never resolve, so that function
    falls back to its own default, while the function given the real ids reads the deployed bytes.
    """
    ac = ctx.client("appconfig")
    acd = ctx.client("appconfigdata")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    app_name, app_id = _new_application(ctx, ac)
    env_name = ctx.unique_name("sim2real-scn-env-")
    env_id = ac.create_environment(ApplicationId=app_id, Name=env_name, Tags=_TAGS)["Id"]
    cp_name = ctx.unique_name("sim2real-scn-cp-")
    cp_id = ac.create_configuration_profile(ApplicationId=app_id, Name=cp_name,
                                            LocationUri="hosted", Type="AWS.Freeform",
                                            Tags=_TAGS)["Id"]
    ds_id = _all_at_once_strategy(ctx, ac)
    version = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id, Content=_V1_BYTES,
        ContentType="application/json")["VersionNumber"]
    done = _deploy(ctx, ac, app_id, env_id, ds_id, cp_id, version)
    assert done["State"] == "COMPLETE", (
        f"the configuration must be healthy and deployed before the fault is observed, got "
        f"{done['State']!r}"
    )
    assert _serve(acd, app_id, env_id, cp_id) == _V1_BYTES, (
        f"the deployed configuration must be servable to the check itself, got "
        f"{_serve(acd, app_id, env_id, cp_id)!r}"
    )

    role = _make_role(ctx, iam, [_LOG_STATEMENT,
                                 {"Effect": "Allow", "Action": _APPCONFIG_ACTIONS,
                                  "Resource": "*"}])
    broken_vars = {"APP_CONFIG_APPLICATION": _logical_id_shaped(app_name),
                   "APP_CONFIG_ENVIRONMENT": _logical_id_shaped(env_name),
                   "APP_CONFIG_CONFIGURATION": _logical_id_shaped(cp_name),
                   "STAGE": "beta"}
    good_vars = {"APP_CONFIG_APPLICATION": app_id, "APP_CONFIG_ENVIRONMENT": env_id,
                 "APP_CONFIG_CONFIGURATION": cp_id, "STAGE": "beta"}
    broken = _create_function(ctx, lam, role, dict(broken_vars))
    good = _create_function(ctx, lam, role, dict(good_vars))

    # POSITIVE CONTROL first: with the real identifiers the function DOES receive the deployment.
    ok = _invoke_until(lam, good, lambda a: a.get("source") == "appconfig",
                       description="the corrected function reads AppConfig")
    assert ok["source"] == "appconfig", (
        f"the corrected function must reach AppConfig, got {ok!r}"
    )
    assert ok["config"] == json.loads(_V1_BYTES), (
        f"the corrected function must receive the DEPLOYED document, got {ok['config']!r}"
    )
    assert ok["config"] != _DEFAULT_ANSWER, (
        f"the corrected function must not be answering from its default, got {ok!r}"
    )

    # THE FAULT: the same handler, the same role, the same deployment — different identifiers.
    bad = _invoke_until(lam, broken, lambda a: a.get("source") == "default",
                        description="the broken function falls back")
    assert bad["source"] == "default", (
        f"a function whose identifiers resolve to nothing must fall back, got {bad!r} — if it "
        f"reached AppConfig, the identifier was resolved for it and the fault was repaired"
    )
    assert bad["code"] == "ResourceNotFoundException", (
        f"the fallback must be caused by ResourceNotFoundException specifically, got {bad!r}"
    )
    assert bad["config"] == _DEFAULT_ANSWER, (
        f"the broken function must return its own default document, got {bad['config']!r}"
    )
    # EFFECT ABSENT: the deployed value never reached it, and the two answers really differ.
    assert bad["config"] != ok["config"], (
        f"the broken and corrected functions must not agree — they do, at {bad['config']!r}, so "
        f"either the fault or the deployment had no effect"
    )
    # ... and the estate is still healthy afterwards, so the fallback was the identifier alone.
    assert _serve(acd, app_id, env_id, cp_id) == _V1_BYTES, (
        f"the configuration must still be servable after the failed reads, got "
        f"{_serve(acd, app_id, env_id, cp_id)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
