"""absent-layer-list-stays-absent-with-a-layered-control."""
from __future__ import annotations

import io
import json
import subprocess
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "absent-layer-list-stays-absent-with-a-layered-control"
GROUP = "environment-fidelity"
SERVICES = ['appconfig', 'iam', 'lambda']

_TAGS = {"sim2real:managed": "true", "sim2real": "lambda-layers-absent"}
_TAGLIST = [{"Key": k, "Value": v} for k, v in _TAGS.items()]

#: The deployed configuration. Two byte-exact documents, so "the data plane serves the deployed
#: version" can be told apart from "the data plane serves something".
_V1_BYTES = b'{"useNewBackend": true}'
_V2_BYTES = b'{"useNewBackend": false}'

#: The value a handler that cannot reach AppConfig falls back to.
_DEFAULT_ANSWER = {"useNewBackend": False}


def _poll_until(probe, predicate, *, timeout_s=180.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate holds, failing after timeout_s."""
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

    AppConfig refuses to delete an application with environments or a profile with hosted versions,
    and deletion protection covers recently touched environments and profiles, hence BYPASS.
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
    """A 0-minute / 0-bake / 100%-growth strategy; the default ramps 20 min with a 10-min bake."""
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


def _logical_id_shaped(stem: str) -> str:
    """A CloudFormation logical id shape: the stem's alphanumerics plus an 8-hex-digit suffix."""
    alnum = "".join(ch for ch in stem if ch.isalnum())
    return f"{alnum}Application{uuid.uuid4().hex[:8].upper()}"


#: The handler reads AppConfig through appconfigdata and reports where its answer came from,
#: so a silent fallback is observable from outside the function.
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
    """Create the inline-source handler, retrying while the fresh role is not yet assumable.

    Right after create_role, create_function fails InvalidParameterValueException ("The role
    defined for the function cannot be assumed by Lambda").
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
            # on_cleanup is LIFO: the log-group reap runs after the function delete, so the group
            # can stay deleted.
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
    """Delete a log group and poll for its reappearance; returns 0 when it stayed gone.

    delete_function does not remove /aws/lambda/<fn>, and a buffered stream can flush after the
    delete and recreate the group, so deletion repeats for several rounds.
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
    """Invoke until the handler's answer satisfies `predicate`, bounded.

    The retry covers IAM propagation: a fresh inline policy is not effective at once.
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


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A function with no layers reports no `Layers` key at all (not an empty list), in both
    GetFunctionConfiguration and GetFunction, while an otherwise identical function with one layer
    reports it as a list of maps with Arn and CodeSize.
    """
    ac = ctx.client("appconfig")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    app_name, app_id = _new_application(ctx, ac)
    role = _make_role(ctx, iam, [_LOG_STATEMENT,
                                 {"Effect": "Allow", "Action": _APPCONFIG_ACTIONS,
                                  "Resource": "*"}])
    env_vars = {"APP_CONFIG_APPLICATION": _logical_id_shaped(app_name),
                "APP_CONFIG_ENVIRONMENT": _logical_id_shaped("env"),
                "APP_CONFIG_CONFIGURATION": _logical_id_shaped("cp"),
                "STAGE": "beta"}

    plain = _create_function(ctx, lam, role, dict(env_vars))
    cfg = lam.get_function_configuration(FunctionName=plain)
    # THE claim: absent, not empty.
    assert "Layers" not in cfg, (
        f"a function created with no Layers argument must report NO Layers key — an emulator that "
        f"returns an empty list has turned 'no extension was attached' into 'an empty extension "
        f"list was declared'; got {cfg.get('Layers')!r}"
    )
    created = lam.get_function(FunctionName=plain)
    assert "Layers" not in created["Configuration"], (
        f"GetFunction's nested configuration must agree, got "
        f"{created['Configuration'].get('Layers')!r}"
    )

    # The differential barrier: a real layer, on an otherwise identical function.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("python/sim2real_marker.py", "MARKER = 'sim2real'\n")
    layer_name = ctx.unique_name("sim2real-scn-layer-")
    published = lam.publish_layer_version(
        LayerName=layer_name, Content={"ZipFile": buf.getvalue()},
        CompatibleRuntimes=["python3.12"])
    ctx.on_cleanup(lambda: lam.delete_layer_version(LayerName=layer_name,
                                                   VersionNumber=published["Version"]))
    assert published["Version"] == 1, (
        f"the first version of a new layer is 1, got {published['Version']!r}"
    )

    layered = _create_function(ctx, lam, role, dict(env_vars),
                              layers=[published["LayerVersionArn"]])
    layered_cfg = lam.get_function_configuration(FunctionName=layered)
    assert "Layers" in layered_cfg, (
        f"a function created WITH a layer must report the key — without this the absence asserted "
        f"above would pass against an emulator that never reports layers at all; got "
        f"{sorted(layered_cfg)!r}"
    )
    assert [entry["Arn"] for entry in layered_cfg["Layers"]] == [
        published["LayerVersionArn"]], (
        f"Layers must be a list of maps naming the attached version ARN, got "
        f"{layered_cfg['Layers']!r}"
    )
    assert layered_cfg["Layers"][0]["CodeSize"] > 0, (
        f"each layer entry reports its code size, got {layered_cfg['Layers'][0]!r}"
    )
    # And the two functions differ in NOTHING else that could explain the difference.
    assert layered_cfg["Environment"]["Variables"] == cfg["Environment"]["Variables"], (
        f"the two functions must be identical apart from the layer, got "
        f"{layered_cfg['Environment']!r} against {cfg['Environment']!r}"
    )
    assert layered_cfg["Runtime"] == cfg["Runtime"] == "python3.12", (
        f"both functions must be on the same runtime, got {layered_cfg['Runtime']!r} and "
        f"{cfg['Runtime']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
