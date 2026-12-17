"""hook-status-outside-enum-refused-traffic-held."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hook-status-outside-enum-refused-traffic-held"
GROUP = "lifecycle-hooks"
SERVICES = ["codedeploy", "lambda", "sqs"]

_ALIAS = "serving"
_TERMINAL = ("Succeeded", "Failed", "Stopped")
_DEPLOYMENT_ID = re.compile(r"^d-[A-Z0-9]{9}$")
_EXECUTION_ID = re.compile(r"^[A-Za-z0-9+/]{64,}={0,2}$")

# The hook hands the ids CodeDeploy invoked it with to the queue and reports nothing itself.
_HOOK_CODE = (
    "import json\n"
    "import os\n"
    "import boto3\n\n"
    "def main(event, context):\n"
    "    boto3.client('sqs').send_message(\n"
    "        QueueUrl=os.environ['HOOK_QUEUE'],\n"
    "        MessageBody=json.dumps({'deployment': event['DeploymentId'],\n"
    "                                'execution': event['LifecycleEventHookExecutionId']}))\n"
    "    return 'relayed'\n"
)
_RELEASE_CODE = "def main(event, context):\n    return 'release'\n"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=120.0):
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
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _refused(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _package(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("relay.py", source)
    return buf.getvalue()


def _make_role(ctx, iam, name, service, statements):
    """A role ``service`` may assume, holding one inline policy of ``statements``."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"),
                             "NoSuchEntity"))
    return arn


def _ready(lam, name):
    """Wait until the function's state and its last update have both settled."""
    deadline = time.monotonic() + 120
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg["State"] == "Active" and cfg.get("LastUpdateStatus", "Successful") == "Successful":
            return
        assert cfg["State"] != "Failed", f"function {name} failed: {cfg.get('StateReason')!r}"
        assert time.monotonic() < deadline, f"function {name} still {cfg['State']!r} after 120s"
        time.sleep(2)


def _create_function(ctx, lam, logs, name, role_arn, source, env=None):
    """Create ``name``, retrying while its new role is not yet assumable by Lambda."""
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    kwargs = {"FunctionName": name, "Runtime": "python3.13", "Handler": "relay.main",
              "Role": role_arn, "Code": {"ZipFile": _package(source)}, "Timeout": 30,
              "Publish": True, "Tags": {"sim2real": CHECK}}
    if env:
        kwargs["Environment"] = {"Variables": env}
    for attempt in range(8):
        try:
            lam.create_function(**kwargs)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))  # IAM propagation of the role created just before
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _ready(lam, name)


def _status(cd, deployment_id):
    return cd.get_deployment(deploymentId=deployment_id)["deploymentInfo"]["status"]


def _finish(cd, deployment_id, budget_s=240):
    """The terminal status the deployment reaches within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        status = _status(cd, deployment_id)
        if status in _TERMINAL:
            return status
        assert time.monotonic() < deadline, f"deployment still {status!r} after {budget_s}s"
        time.sleep(2)


def _halt(cd, deployment_id):
    """Stop the deployment if it is still running, then wait for it to end."""
    if _status(cd, deployment_id) not in _TERMINAL:
        try:
            cd.stop_deployment(deploymentId=deployment_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DeploymentAlreadyCompletedException":
                raise
    _finish(cd, deployment_id)


def _relayed(sqs, queue_url, deployment_id, budget_s=180):
    """The hook execution id the hook relayed for ``deployment_id``."""
    deadline = time.monotonic() + budget_s
    while True:
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                  WaitTimeSeconds=10).get("Messages", [])
        for msg in got:
            body = json.loads(msg["Body"])
            if body.get("deployment") == deployment_id:
                return body["execution"]
        assert time.monotonic() < deadline, f"the hook relayed nothing for the deployment in {budget_s}s"


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A hook result of 'Passed', not a lifecycle event status, is refused and traffic stays on the
    old version; the same hook then reported 'Succeeded' is accepted and the alias moves.
    """
    cd = ctx.client("codedeploy")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-cdhq-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    release = ctx.unique_name("sim2real-behav-cdrel-")
    hook = ctx.unique_name("sim2real-behav-cdhook-")
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:"
    exec_arn = _make_role(ctx, iam, ctx.unique_name("sim2real-behav-cdx-"), "lambda.amazonaws.com",
                          [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}])
    deploy_arn = _make_role(ctx, iam, ctx.unique_name("sim2real-behav-cdr-"),
                            "codedeploy.amazonaws.com", [
        {"Effect": "Allow",
         "Action": ["lambda:GetAlias", "lambda:UpdateAlias", "lambda:GetFunction",
                    "lambda:GetFunctionConfiguration", "lambda:GetProvisionedConcurrencyConfig"],
         "Resource": [fn_arn + release, fn_arn + release + ":*"]},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction",
         "Resource": [fn_arn + hook, fn_arn + hook + ":*"]}])

    _create_function(ctx, lam, logs, release, exec_arn, _RELEASE_CODE)
    lam.update_function_configuration(FunctionName=release, Description="next release")
    _ready(lam, release)
    target = lam.publish_version(FunctionName=release)["Version"]
    assert target == "2", f"the second published version is {target!r}, expected '2'"
    lam.create_alias(FunctionName=release, Name=_ALIAS, FunctionVersion="1")
    _create_function(ctx, lam, logs, hook, exec_arn, _HOOK_CODE, {"HOOK_QUEUE": queue_url})

    app = ctx.unique_name("sim2real-behav-cdapp-")
    group = ctx.unique_name("sim2real-behav-cddg-")
    cd.create_application(applicationName=app, computePlatform="Lambda",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: cd.delete_application(applicationName=app))
    for attempt in range(8):
        try:
            cd.create_deployment_group(
                applicationName=app, deploymentGroupName=group, serviceRoleArn=deploy_arn,
                deploymentConfigName="CodeDeployDefault.LambdaAllAtOnce",
                deploymentStyle={"deploymentType": "BLUE_GREEN",
                                 "deploymentOption": "WITH_TRAFFIC_CONTROL"})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))  # IAM propagation of the deployment role
    ctx.on_cleanup(lambda: cd.delete_deployment_group(applicationName=app,
                                                      deploymentGroupName=group))

    appspec = {"version": 0.0,
               "Resources": [{"release": {"Type": "AWS::Lambda::Function", "Properties": {
                   "Name": release, "Alias": _ALIAS, "CurrentVersion": "1",
                   "TargetVersion": target}}}],
               "Hooks": [{"BeforeAllowTraffic": hook}]}
    deployment_id = cd.create_deployment(
        applicationName=app, deploymentGroupName=group,
        revision={"revisionType": "AppSpecContent",
                  "appSpecContent": {"content": json.dumps(appspec)}})["deploymentId"]
    ctx.on_cleanup(lambda: _halt(cd, deployment_id))
    assert _DEPLOYMENT_ID.match(deployment_id), f"deployment id {deployment_id!r} is malformed"

    execution_id = _relayed(sqs, queue_url, deployment_id)
    assert isinstance(execution_id, str) and _EXECUTION_ID.match(execution_id), (
        f"the hook was invoked with a malformed execution id: {len(str(execution_id))} chars, "
        f"non-alphanumerics {sorted(set(re.sub(r'[A-Za-z0-9]', '', str(execution_id))))}")

    bad = "Passed"
    refused = _refused(lambda: cd.put_lifecycle_event_hook_execution_status(
        deploymentId=deployment_id, lifecycleEventHookExecutionId=execution_id, status=bad))
    assert refused == ("InvalidLifecycleEventHookExecutionStatusException",
                       f"Unsupported Container lifecycle event hook execution status {bad}"), (
        f"a hook result of {bad!r} was answered {refused!r}")

    served = lam.get_alias(FunctionName=release, Name=_ALIAS)["FunctionVersion"]
    assert served == "1", f"after the refused report the alias serves {served!r}, expected '1'"

    accepted = cd.put_lifecycle_event_hook_execution_status(
        deploymentId=deployment_id, lifecycleEventHookExecutionId=execution_id, status="Succeeded")
    assert accepted["lifecycleEventHookExecutionId"] == execution_id, (
        "the accepted report echoed a different hook execution id")

    final = _finish(cd, deployment_id)
    assert final == "Succeeded", f"after the hook reported Succeeded the deployment ended {final!r}"
    served = lam.get_alias(FunctionName=release, Name=_ALIAS)["FunctionVersion"]
    assert served == target, f"the finished deployment left the alias on {served!r}, not {target!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
