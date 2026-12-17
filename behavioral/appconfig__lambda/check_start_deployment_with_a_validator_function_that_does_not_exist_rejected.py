"""start-deployment-with-a-validator-function-that-does-not-exist-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-deployment-with-a-validator-function-that-does-not-exist-rejected"
GROUP = "validators"
SERVICES = ["appconfig", "lambda"]

_LABEL = {"sim2real": CHECK}
_PROFILE = re.compile(r"[a-z0-9]{7}")
_REQUEST = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_ENDED = {"COMPLETE", "ROLLED_BACK", "REVERTED"}
_REASON = "configuration must be a JSON object"
# Accepts any JSON object and raises on anything else, so an invocation is visible.
_HANDLER = (
    "import base64, json\n"
    "def handler(event, context):\n"
    "    if not isinstance(json.loads(base64.b64decode(event['content'])), dict):\n"
    f"        raise ValueError('{_REASON}')\n"
)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete the log group until several consecutive reads find it absent."""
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


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a success raises naming its result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _role(iam, name: str) -> str:
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    return iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]


def _function(lam, name: str, role_arn: str) -> str:
    """Create the validator function, waiting out the new role's propagation, until Active."""
    pause = 1.0
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip()}, Timeout=10, Tags=_LABEL,
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    lam.add_permission(FunctionName=name, StatementId="appconfig-validate",
                       Action="lambda:InvokeFunction", Principal="appconfig.amazonaws.com")
    return arn


def _until_ended(ac, app_id: str, env_id: str, number: int, left) -> str:
    budget = 240.0 if left is None else max(5.0, min(240.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        state = ac.get_deployment(
            ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)["State"]
        if state in _ENDED:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {state!r} after {budget}s")
        time.sleep(2)


def _deployed_profiles(ac, app_id: str, env_id: str) -> list:
    seen = []
    for page in ac.get_paginator("list_deployments").paginate(
            ApplicationId=app_id, EnvironmentId=env_id):
        seen.extend(item["ConfigurationName"] for item in page["Items"])
    return sorted(seen)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartDeployment invokes each Lambda validator: content the function raises on is refused,
    as is a validator naming a function that does not exist, and neither starts a deployment;
    valid content deploys, and once the missing function exists the same call deploys.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-validators.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ac = ctx.client("appconfig")

    role = ctx.unique_name("sim2real-xsvc-acvfr-")
    role_arn = _role(iam, role)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    present = ctx.unique_name("sim2real-xsvc-acvfp-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{present}"))
    present_arn = _function(lam, present, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=present),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(present)}",
        present_arn), f"the validator function's ARN is shaped {present_arn!r}"
    absent = ctx.unique_name("sim2real-xsvc-acvfa-")
    absent_arn = present_arn.rsplit(":", 1)[0] + ":" + absent

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-acvf-"), Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    assert _PROFILE.fullmatch(app_id), f"the application got an Id shaped {app_id!r}"
    profiles = {}
    for label, arn, content in (("present", present_arn, {"retries": 2}),
                                ("absent", absent_arn, {"retries": 2}),
                                ("array", present_arn, [2])):
        pid = ac.create_configuration_profile(
            ApplicationId=app_id, Name=label, LocationUri="hosted", Type="AWS.Freeform",
            Validators=[{"Type": "LAMBDA", "Content": arn}], Tags=_LABEL)["Id"]
        ctx.on_cleanup(_teardown(
            lambda pid=pid: ac.delete_configuration_profile(
                ApplicationId=app_id, ConfigurationProfileId=pid, DeletionProtectionCheck="BYPASS"),
            "ResourceNotFoundException"))
        assert _PROFILE.fullmatch(pid), f"profile {label!r} got an Id shaped {pid!r}"
        number = ac.create_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=pid, ContentType="application/json",
            Content=json.dumps(content).encode())["VersionNumber"]
        ctx.on_cleanup(_teardown(
            lambda pid=pid, number=number: ac.delete_hosted_configuration_version(
                ApplicationId=app_id, ConfigurationProfileId=pid, VersionNumber=number),
            "ResourceNotFoundException"))
        assert number == 1, f"profile {label!r}'s first hosted version is numbered {number!r}"
        profiles[label] = (pid, str(number))

    env_id = ac.create_environment(ApplicationId=app_id, Name="live", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(ApplicationId=app_id, EnvironmentId=env_id,
                                      DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert _PROFILE.fullmatch(env_id), f"the environment got an Id shaped {env_id!r}"
    strategy = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-acvfs-"), DeploymentDurationInMinutes=0,
        GrowthFactor=100, FinalBakeTimeInMinutes=0, ReplicateTo="NONE", Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy),
                             "ResourceNotFoundException"))
    assert _PROFILE.fullmatch(strategy), f"the deployment strategy got an Id shaped {strategy!r}"

    def deploy(label: str):
        pid, version = profiles[label]
        return ac.start_deployment(
            ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy,
            ConfigurationProfileId=pid, ConfigurationVersion=version, Tags=_LABEL)

    denial = (
        f"Error when calling lambda function {absent_arn}. Access denied. "
        "Please supply appconfig.amazonaws.com with resource permissions to lambda function"
    )
    got = _refusal(lambda: deploy("absent"))
    assert got == ("BadRequestException", denial), (
        f"a validator naming a function that does not exist gave {got!r}"
    )
    code, message = _refusal(lambda: deploy("array"))
    head = (
        'Function Error: Unhandled, Log Result: null, Payload: {"errorMessage": '
        f'"{_REASON}", "errorType": "ValueError", "requestId": "'
    )
    tail = '", "stackTrace": ' + json.dumps([
        '  File "/var/task/index.py", line 4, in handler\n'
        f"    raise ValueError('{_REASON}')\n"]) + "}"
    invoked = message[len(head):-len(tail)]
    assert (code, message.startswith(head), message.endswith(tail),
            bool(_REQUEST.fullmatch(invoked))) == ("BadRequestException", True, True, True), (
        f"content the validator function refuses gave {(code, message)!r}"
    )
    listed = _deployed_profiles(ac, app_id, env_id)
    assert listed == [], f"deployments listed after the refusals: {listed!r}"

    first = deploy("present")["DeploymentNumber"]
    assert first == 1, f"the first deployment in the environment is numbered {first!r}"
    state = _until_ended(ac, app_id, env_id, first, ctx.time_left())
    assert state == "COMPLETE", f"the deployment validated by an existing function ended {state!r}"

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{absent}"))
    created_arn = _function(lam, absent, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=absent),
                             "ResourceNotFoundException"))
    assert created_arn == absent_arn, "the function created later has another ARN than the validator"
    pause = 1.0
    for attempt in range(10):
        try:
            started = deploy("absent")
            break
        except ClientError as exc:
            late = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            assert late == ("BadRequestException", denial), (
                f"the deployment after the function exists was refused differently: {late!r}"
            )
            if attempt == 9:
                raise AssertionError(f"still refused once the function exists: {late!r}") from exc
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    assert started["DeploymentNumber"] == 2, (
        f"the second deployment is numbered {started['DeploymentNumber']!r}"
    )
    state = _until_ended(ac, app_id, env_id, started["DeploymentNumber"], ctx.time_left())
    assert state == "COMPLETE", f"the deployment once the function exists ended {state!r}"
    listed = _deployed_profiles(ac, app_id, env_id)
    assert listed == ["absent", "present"], f"deployments listed at the end: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
