"""function-environment-variables-round-trip-logical-ids-verbatim."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-environment-variables-round-trip-logical-ids-verbatim"
GROUP = "environment-fidelity"
SERVICES = ['appconfig', 'iam', 'lambda']

_TAGS = {"sim2real:managed": "true", "sim2real": "lambda-env-vars-verbatim"}
_TAGLIST = [{"Key": k, "Value": v} for k, v in _TAGS.items()]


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
    app_id = ac.create_application(Name=name, Description="env-var round-trip scenario",
                                   Tags=_TAGS)["Id"]
    ctx.on_cleanup(lambda: _purge_application(ctx, ac, app_id))
    return name, app_id


def _logical_id_shaped(stem: str) -> str:
    """A CloudFormation LOGICAL id: a construct path with the punctuation stripped and an
    8-hex-digit suffix. SYNTHESISED from this check's own names — the
    fault is the shape of the identifier, not any particular one.
    """
    alnum = "".join(ch for ch in stem if ch.isalnum())
    return f"{alnum}Application{uuid.uuid4().hex[:8].upper()}"


#: A minimal deployment package. The check never invokes the function — the fault under test is in
#: the stored environment map, not the handler's own logic.
_HANDLER_SRC = """
def handler(event, context):
    return {"ok": True}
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
    """Delete a log group and poll for its REAPPEARANCE.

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


@tags('axis:happy-path', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """A function's environment variables round-trip verbatim: a value shaped like a
    CloudFormation logical id comes back unresolved, every other variable survives beside it,
    and an unrelated configuration update leaves the whole map untouched.
    """
    ac = ctx.client("appconfig")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    app_name, app_id = _new_application(ctx, ac)
    env_name = ctx.unique_name("sim2real-scn-env-")
    env_id = ac.create_environment(ApplicationId=app_id, Name=env_name, Tags=_TAGS)["Id"]
    cp_name = ctx.unique_name("sim2real-scn-cp-")
    cp_id = ac.create_configuration_profile(ApplicationId=app_id, Name=cp_name,
                                            LocationUri="hosted", Type="AWS.Freeform",
                                            Tags=_TAGS)["Id"]
    wrong = {"APP_CONFIG_APPLICATION": _logical_id_shaped(app_name),
             "APP_CONFIG_ENVIRONMENT": _logical_id_shaped(env_name),
             "APP_CONFIG_CONFIGURATION": _logical_id_shaped(cp_name),
             "STAGE": "beta"}
    role = _make_role(ctx, iam, [_LOG_STATEMENT,
                                 {"Effect": "Allow", "Action": _APPCONFIG_ACTIONS,
                                  "Resource": "*"}])
    name = _create_function(ctx, lam, role, dict(wrong))

    cfg = lam.get_function_configuration(FunctionName=name)
    got = cfg["Environment"]["Variables"]
    assert got == wrong, (
        f"the environment map must round-trip exactly as declared; got {got!r}, expected {wrong!r}"
    )
    for key, value in wrong.items():
        assert got[key] == value, (
            f"{key} must come back byte-identical, got {got[key]!r} for {value!r}"
        )
    # The FAULT survives: none of the three stored values is the real identifier.
    for key, real in (("APP_CONFIG_APPLICATION", app_id),
                      ("APP_CONFIG_ENVIRONMENT", env_id),
                      ("APP_CONFIG_CONFIGURATION", cp_id)):
        assert got[key] != real, (
            f"{key} must still hold the logical-id-shaped string, not the resolved {real!r} — an "
            f"emulator that resolves it has repaired the fault under test; got {got[key]!r}"
        )
    assert "Error" not in cfg["Environment"], (
        f"a valid environment map reports no Error member, got {cfg['Environment']!r}"
    )
    assert got["STAGE"] == "beta", (
        f"an unrelated variable must survive beside the three broken ones, got {got!r}"
    )

    # An unrelated update must not disturb them, which is where a normalising emulator shows itself.
    lam.update_function_configuration(FunctionName=name, Description="an unrelated update")
    lam.get_waiter("function_updated_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    after = lam.get_function_configuration(FunctionName=name)
    assert after["Description"] == "an unrelated update", (
        f"the update must take effect, got {after.get('Description')!r}"
    )
    assert after["Environment"]["Variables"] == wrong, (
        f"an update that did not mention the environment must leave every variable untouched; got "
        f"{after['Environment']['Variables']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
