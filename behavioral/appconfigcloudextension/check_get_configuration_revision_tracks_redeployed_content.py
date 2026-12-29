"""get-configuration-revision-tracks-redeployed-content."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-configuration-revision-tracks-redeployed-content"
GROUP = "configuration"
SERVICES = ["appconfigcloudextension"]

_LAYER = "/aws/service/aws-cloudextensions/lambda-layer-x86_64"
_POLL_SECONDS = 5

# Each invocation sends its steps to the runtime on localhost, in order, and returns every
# answer's status and parsed body.
_FUNCTION_SOURCE = '''
import json
import urllib.error
import urllib.request

LOCAL = "http://localhost:5333/appconfig/"


def _send(target, params):
    request = urllib.request.Request(
        LOCAL, method="POST", data=json.dumps(params).encode(),
        headers={"Content-Type": "application/x-amz-json-1.1",
                 "X-Amz-Target": "AppConfig." + target},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as answer:
            return answer.status, json.loads(answer.read() or b"null")
    except urllib.error.HTTPError as refusal:
        return refusal.code, json.loads(refusal.read() or b"null")


def handler(event, context):
    results = []
    for step in event["steps"]:
        status, body = _send(step["target"], step["params"])
        results.append({"status": status, "body": body})
    return results
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _cap(ctx, wanted: float) -> float:
    """A wait bound that leaves room for teardown inside the check's own budget."""
    left = ctx.time_left()
    return wanted if left is None else max(10.0, min(wanted, left - 120))


def _package() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("index.py", _FUNCTION_SOURCE)
    return raw.getvalue()


def _deploy(ac, app: str, env: str, profile: str, strategy: str, number: int, mark: dict,
            budget_s: float) -> None:
    """Deploy hosted version ``number`` and wait for the deployment to complete."""
    started = ac.start_deployment(
        ApplicationId=app, EnvironmentId=env, ConfigurationProfileId=profile,
        DeploymentStrategyId=strategy, ConfigurationVersion=str(number), Tags=mark,
    )["DeploymentNumber"]
    ac.get_waiter("deployment_complete").wait(
        ApplicationId=app, EnvironmentId=env, DeploymentNumber=started,
        WaiterConfig={"Delay": 2, "MaxAttempts": max(5, int(budget_s // 2))},
    )


def _launch(lam, name: str, role_arn: str, layer: str, runtime_profile: str) -> None:
    """Create the function; a role created moments ago is refused until Lambda can assume it."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": _package()}, Architectures=["x86_64"],
                Layers=[layer], Timeout=60, MemorySize=256, Tags={"sim2real": CHECK},
                Environment={"Variables": {"AWS_CLOUDEXTENSIONS_PROFILE": runtime_profile}},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _call(lam, name: str, steps: list) -> list:
    reply = lam.invoke(FunctionName=name, Payload=json.dumps({"steps": steps}).encode())
    text = reply["Payload"].read().decode()
    assert "FunctionError" not in reply, f"the function raised: {text[:600]!r}"
    results = json.loads(text)
    assert isinstance(results, list) and len(results) == len(steps), (
        f"{len(steps)} steps came back as {results!r}")
    return results


def _served(answer: dict) -> tuple[dict, str]:
    """The decoded document and the revision of a successful GetConfiguration answer."""
    assert answer["status"] == 200, f"GetConfiguration answered {answer!r}"
    body = answer["body"]
    return json.loads(base64.b64decode(body["content"])), body["revision"]


def _await_served(lam, name: str, ask: dict, want: dict, budget_s: float) -> str:
    """Invoke until GetConfiguration serves ``want``, then return its revision."""
    deadline = time.monotonic() + budget_s
    seen = None
    for _ in range(25):
        document, revision = _served(_call(lam, name, [ask])[0])
        if document == want:
            return revision
        seen = document
        if time.monotonic() > deadline:
            break
        time.sleep(2)
    raise AssertionError(f"GetConfiguration still served {seen!r}, deployed {want!r}")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GetConfiguration's revision changes when a new deployment changes the served content, stays
    the same across reads of unchanged content, and returns to its first value when the first
    content is deployed again.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/cloud-extensions-ext-appconfig-using.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/cloud-extensions-ext-appconfig-how-it-works.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/cloud-extensions-ext-appconfig-configuration.html
    """
    ac = ctx.client("appconfig")
    cx = ctx.client("cloudextensions")
    iam = ctx.client("iam")
    lam = ctx.client("lambda", config=Config(read_timeout=90, retries={"max_attempts": 1}))
    logs = ctx.client("logs")
    ssm = ctx.client("ssm")
    mark = {"sim2real": CHECK}
    base = ctx.unique_name("sim2real-cxrev-")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    app = ac.create_application(Name=base, Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app),
                             "ResourceNotFoundException"))
    env = ac.create_environment(ApplicationId=app, Name="stage", Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_environment(ApplicationId=app, EnvironmentId=env,
                                      DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    profile = ac.create_configuration_profile(
        ApplicationId=app, Name="settings", LocationUri="hosted", Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app, ConfigurationProfileId=profile,
                                                DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    strategy = ac.create_deployment_strategy(
        Name=base, DeploymentDurationInMinutes=0, FinalBakeTimeInMinutes=0, GrowthFactor=100,
        ReplicateTo="NONE", Tags=mark)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy),
                             "ResourceNotFoundException"))

    def store(document: dict) -> int:
        number = ac.create_hosted_configuration_version(
            ApplicationId=app, ConfigurationProfileId=profile, ContentType="application/json",
            Content=json.dumps(document, sort_keys=True).encode(),
        )["VersionNumber"]
        ctx.on_cleanup(_teardown(
            lambda n=number: ac.delete_hosted_configuration_version(
                ApplicationId=app, ConfigurationProfileId=profile, VersionNumber=n),
            "ResourceNotFoundException"))
        return number

    first = {"mode": "blue", "seed": ctx.unique_name("a-"), "workers": 3}
    second = {"mode": "green", "seed": ctx.unique_name("b-"), "workers": 4}
    v_first, v_second, v_again = store(first), store(second), store(first)

    runtime = cx.create_profile(
        name=base, tags=mark,
        extensionDefaults={"interfaceDefaults": {"http": {"authentication": {"none": True}}}},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: cx.delete_profile(identifier=runtime),
                             "ResourceNotFoundException"))
    entry = cx.create_profile_entry(
        profileIdentifier=runtime, extensionIdentifier="aws:appconfig", approve=["appconfigdata"],
        versionPolicy={"updateStrategy": "AUTOMATIC", "versionSelector": "1.x.x"},
        settings={"pollInterval": _POLL_SECONDS}, tags=mark,
    )["id"]
    ctx.on_cleanup(_teardown(
        lambda: cx.delete_profile_entry(profileIdentifier=runtime, identifier=entry),
        "ResourceNotFoundException"))

    group = f"/aws/lambda/{base}"
    group_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    config_arn = (f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:application/{app}"
                  f"/environment/{env}/configuration/{profile}")
    iam.create_role(
        RoleName=base, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"Service": "lambda.amazonaws.com"}}]}),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=base), "NoSuchEntity"))
    iam.put_role_policy(RoleName=base, PolicyName="reader", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "cloudextensions:SyncState", "Resource": "*"},
            {"Effect": "Allow", "Resource": config_arn,
             "Action": ["appconfig:StartConfigurationSession",
                        "appconfig:GetLatestConfiguration"]},
            # The group exists before the function, so the role needs no CreateLogGroup.
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": [group_arn, f"{group_arn}:*"]},
        ]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=base, PolicyName="reader"),
                             "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=base)["Role"]["Arn"]

    _deploy(ac, app, env, profile, strategy, v_first, mark, _cap(ctx, 240))

    logs.create_log_group(logGroupName=group, tags=mark)
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    layer = ssm.get_parameter(Name=_LAYER)["Parameter"]["Value"]
    _launch(lam, base, role_arn, layer, base)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=base),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=base, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ask = {"target": "GetConfiguration",
           "params": {"application": app, "environment": env, "configuration": profile}}
    one, two = _call(lam, base, [ask, ask])
    doc_one, rev_one = _served(one)
    doc_two, rev_two = _served(two)
    assert doc_one == first and doc_two == first, (
        f"served {doc_one!r} then {doc_two!r}, deployed {first!r}")
    assert isinstance(rev_one, str) and len(rev_one) == 11, (
        f"revision {rev_one!r} is not an 11-character string")
    assert rev_two == rev_one, f"unchanged content read as revision {rev_one!r} then {rev_two!r}"

    _deploy(ac, app, env, profile, strategy, v_second, mark, _cap(ctx, 240))
    rev_changed = _await_served(lam, base, ask, second, _cap(ctx, 6 * _POLL_SECONDS + 30))
    assert isinstance(rev_changed, str) and len(rev_changed) == 11, (
        f"revision {rev_changed!r} is not an 11-character string")
    assert rev_changed != rev_one, (
        f"the revision stayed {rev_one!r} when the content changed from {first!r} to {second!r}")

    _deploy(ac, app, env, profile, strategy, v_again, mark, _cap(ctx, 240))
    rev_back = _await_served(lam, base, ask, first, _cap(ctx, 6 * _POLL_SECONDS + 30))
    assert rev_back == rev_one, (
        f"the first content, deployed again as a new version, read as revision {rev_back!r}; "
        f"it first read as {rev_one!r} and the second content as {rev_changed!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
