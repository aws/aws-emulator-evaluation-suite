"""stopped-lambda-deployment-notifies-only-the-stop-trigger-and-holds-the-canary."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stopped-lambda-deployment-notifies-only-the-stop-trigger-and-holds-the-canary"
GROUP = "eventing"
SERVICES = ["codedeploy", "sns", "sqs"]

STOP_TRIGGER = "sim2real-halt-watch"
OUTCOME_TRIGGER = "sim2real-outcome-watch"
FINISHED = ("Succeeded", "Failed", "Stopped")
CANARY_WEIGHT = 0.25
# Terminal, non-success values of the target and lifecycle-event status enums.
UNSUCCEEDED = frozenset({"Failed", "Skipped"})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, want: float) -> float:
    """``want`` seconds, cut to what the check's own deadline still leaves."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(want, left - 45.0))


def _poll(read, done, *, timeout_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when ``timeout_s`` runs out."""
    deadline = time.monotonic() + timeout_s
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {timeout_s:.0f}s waiting for {what}; last {value!r}")
        time.sleep(delay)
        delay = min(2.0, delay * 1.5)


def _purge_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _role(ctx, iam, prefix: str, service: str, statements: list) -> str:
    name = ctx.unique_name(prefix)[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: _purge_role(iam, n), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="inline",
                            PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                       "Statement": statements}))
    return arn


def _zip(marker: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", f"def handler(event, context):\n    return {marker!r}\n")
    return buf.getvalue()


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 60.0) -> None:
    """Delete ``name`` until three consecutive reads find it absent; raise if it keeps returning."""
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2)


def _function(ctx, lam, logs, role_arn: str):
    """A function with two published versions and an alias on the first."""
    name = ctx.unique_name("sim2real-xsvc-cdstop")[:64]
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=name, Runtime="python3.13", Role=role_arn,
                                Handler="app.handler", Code={"ZipFile": _zip("first")},
                                Timeout=5, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A just-created execution role is not yet assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    first = lam.publish_version(FunctionName=name)["Version"]
    lam.update_function_code(FunctionName=name, ZipFile=_zip("second"))
    lam.get_waiter("function_updated_v2").wait(FunctionName=name,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    second = lam.publish_version(FunctionName=name)["Version"]
    lam.create_alias(FunctionName=name, Name="serving", FunctionVersion=first)
    return name, first, second


def _topic_into_queue(ctx, sns, sqs, label: str) -> dict:
    """A topic delivering raw into its own queue; the subscription is removed before either end."""
    q_url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-xsvc-{label}")[:80],
                             tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=q_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    q_arn = sqs.get_queue_attributes(QueueUrl=q_url,
                                     AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    topic = sns.create_topic(Name=ctx.unique_name(f"sim2real-xsvc-{label}")[:256],
                             Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    sqs.set_queue_attributes(QueueUrl=q_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": q_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}],
    })})
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=q_arn,
                        Attributes={"RawMessageDelivery": "true"},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    return {"topic": topic, "queue": q_url}


def _notices(sqs, q_url: str, deployment_id: str) -> list:
    """JSON trigger notices for ``deployment_id`` currently readable on the queue."""
    found = []
    for msg in sqs.receive_message(QueueUrl=q_url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=1).get("Messages", []):
        sqs.delete_message(QueueUrl=q_url, ReceiptHandle=msg["ReceiptHandle"])
        try:
            body = json.loads(msg["Body"])
        except ValueError:
            continue  # the one-time plain-text notice a newly configured trigger sends
        if isinstance(body, dict) and body.get("deploymentId") == deployment_id:
            found.append(body)
    return found


def _stop_deployment(cd, deployment_id: str) -> None:
    try:
        cd.stop_deployment(deploymentId=deployment_id, autoRollbackEnabled=False)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DeploymentAlreadyCompletedException":
            raise


@tags("axis:negative-delivery", "cap:c4", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """Stopping a canary Lambda deployment publishes to the DeploymentStop trigger's topic only,
    no success, failure or rollback notice follows, and the alias keeps its canary weight.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_StopDeployment.html
    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/monitoring-sns-event-notifications.html
    """
    cd = ctx.client("codedeploy")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    halt = _topic_into_queue(ctx, sns, sqs, "cdhalt")
    outcome = _topic_into_queue(ctx, sns, sqs, "cdoutcome")

    exec_role = _role(ctx, iam, "sim2real-xsvc-cdfn-", "lambda.amazonaws.com", [])
    fn, first, second = _function(ctx, lam, logs, exec_role)
    fn_arn = lam.get_function(FunctionName=fn)["Configuration"]["FunctionArn"]
    deploy_role = _role(ctx, iam, "sim2real-xsvc-cdsvc-", "codedeploy.amazonaws.com", [
        {"Effect": "Allow",
         "Action": ["lambda:GetAlias", "lambda:UpdateAlias", "lambda:GetFunction",
                    "lambda:GetProvisionedConcurrencyConfig", "lambda:InvokeFunction"],
         "Resource": [fn_arn, f"{fn_arn}:*"]},
        {"Effect": "Allow", "Action": "sns:Publish",
         "Resource": [halt["topic"], outcome["topic"]]},
        {"Effect": "Allow", "Action": "cloudwatch:DescribeAlarms", "Resource": "*"},
    ])

    app = ctx.unique_name("sim2real-xsvc-cdapp")[:100]
    cd.create_application(applicationName=app, computePlatform="Lambda",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))
    # The canary holds the deployment open for five minutes, so the stop lands mid-shift.
    config = ctx.unique_name("sim2real-xsvc-cdcfg")[:100]
    cd.create_deployment_config(
        deploymentConfigName=config, computePlatform="Lambda",
        trafficRoutingConfig={"type": "TimeBasedCanary", "timeBasedCanary": {
            "canaryPercentage": int(CANARY_WEIGHT * 100), "canaryInterval": 5}})
    ctx.on_cleanup(_teardown(lambda: cd.delete_deployment_config(deploymentConfigName=config),
                             "DeploymentConfigDoesNotExistException"))

    group = ctx.unique_name("sim2real-xsvc-cdgrp")[:100]
    triggers = [
        {"triggerName": STOP_TRIGGER, "triggerTargetArn": halt["topic"],
         "triggerEvents": ["DeploymentStop"]},
        {"triggerName": OUTCOME_TRIGGER, "triggerTargetArn": outcome["topic"],
         "triggerEvents": ["DeploymentSuccess", "DeploymentFailure", "DeploymentRollback"]},
    ]
    for attempt in range(10):
        try:
            cd.create_deployment_group(
                applicationName=app, deploymentGroupName=group, serviceRoleArn=deploy_role,
                deploymentConfigName=config, triggerConfigurations=triggers,
                deploymentStyle={"deploymentType": "BLUE_GREEN",
                                 "deploymentOption": "WITH_TRAFFIC_CONTROL"},
                tags=[{"Key": "sim2real", "Value": CHECK}])
            break
        except ClientError as exc:
            # The new service role is not yet assumable by CodeDeploy.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=group),
        "DeploymentGroupDoesNotExistException", "ApplicationDoesNotExistException"))

    appspec = {"version": 0.0, "Resources": [{"target": {
        "Type": "AWS::Lambda::Function",
        "Properties": {"Name": fn, "Alias": "serving", "CurrentVersion": first,
                       "TargetVersion": second}}}]}
    deployment_id = cd.create_deployment(
        applicationName=app, deploymentGroupName=group,
        revision={"revisionType": "AppSpecContent",
                  "appSpecContent": {"content": json.dumps(appspec)}},
    )["deploymentId"]
    ctx.on_cleanup(lambda d=deployment_id: _stop_deployment(cd, d))

    canary = {second: CANARY_WEIGHT}
    _poll(lambda: lam.get_alias(FunctionName=fn, Name="serving"),
          lambda a: (a.get("RoutingConfig") or {}).get("AdditionalVersionWeights") == canary,
          timeout_s=_budget_s(ctx, 240), what=f"the alias to carry the canary weight {canary!r}")
    live = cd.get_deployment(deploymentId=deployment_id)["deploymentInfo"]["status"]
    assert live == "InProgress", (
        f"with the canary applied and five minutes before the full shift, the deployment must be "
        f"'InProgress', got {live!r}")

    started = time.monotonic()
    stop = cd.stop_deployment(deploymentId=deployment_id, autoRollbackEnabled=False)
    assert stop.get("status") == "Succeeded", (
        f"StopDeployment reports the stop request's own status; expected 'Succeeded', got "
        f"{stop.get('status')!r} ({stop.get('statusMessage')!r})")

    info = _poll(lambda: cd.get_deployment(deploymentId=deployment_id)["deploymentInfo"],
                 lambda i: i.get("status") in FINISHED, timeout_s=_budget_s(ctx, 240),
                 what="the stopped deployment to finish")
    assert info["status"] == "Stopped", (
        f"a deployment ended by StopDeployment must read 'Stopped', got {info['status']!r} with "
        f"errorInformation {info.get('errorInformation')!r}")
    assert (info.get("errorInformation") or {}).get("code") == "MANUAL_STOP", (
        f"the stopped deployment must attribute its end to MANUAL_STOP, got "
        f"{info.get('errorInformation')!r}")

    seen: list = []
    _poll(lambda: seen.extend(_notices(sqs, halt["queue"], deployment_id)) or seen,
          lambda s: bool(s), timeout_s=_budget_s(ctx, 180),
          what="the DeploymentStop trigger's notice at the subscribed queue")
    latency = time.monotonic() - started
    notice = seen[0]
    assert notice.get("eventTriggerName") == STOP_TRIGGER, (
        f"the notice must name the trigger that fired, {STOP_TRIGGER!r}; got "
        f"{notice.get('eventTriggerName')!r} in {notice!r}")
    assert (notice.get("applicationName"), notice.get("deploymentGroupName")) == (app, group), (
        f"the notice must name the application and group; got "
        f"{(notice.get('applicationName'), notice.get('deploymentGroupName'))!r}")
    status = notice.get("status")
    assert isinstance(status, str) and status and status.lower() not in ("succeeded", "failed"), (
        f"the stop notice must carry a status that is neither a success nor a failure; got "
        f"{status!r}")
    assert notice.get("region") == ctx.region, (
        f"the notice's region must be {ctx.region!r}, got {notice.get('region')!r}")

    # Nothing else is announced: no success, failure or rollback for the stopped deployment.
    window = max(10.0, 3 * latency)
    stray: list = []
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        stray.extend(_notices(sqs, outcome["queue"], deployment_id))
        stray.extend(_notices(sqs, halt["queue"], deployment_id))
    assert stray == [], (
        f"after the stop notice no further trigger notice may arrive for {window:.0f}s; got "
        f"{[(s.get('eventTriggerName'), s.get('status')) for s in stray]!r}")

    # The traffic shift's last step never runs: the alias stays at its canary split.
    for read in (1, 2):
        alias = lam.get_alias(FunctionName=fn, Name="serving")
        weights = (alias.get("RoutingConfig") or {}).get("AdditionalVersionWeights")
        assert (alias["FunctionVersion"], weights) == (first, canary), (
            f"read {read}: a deployment stopped without rollback leaves the alias on version "
            f"{first} with {canary!r}; got {alias['FunctionVersion']!r} with {weights!r}")

    target = cd.get_deployment_target(deploymentId=deployment_id,
                                      targetId=f"{fn}:serving")["deploymentTarget"]["lambdaTarget"]
    events = {e["lifecycleEventName"]: e["status"] for e in target.get("lifecycleEvents", [])}
    # The interrupted shift ends unsucceeded and the hook after it never succeeds.
    assert set(events) == {"BeforeAllowTraffic", "AllowTraffic", "AfterAllowTraffic"}, (
        f"the Lambda target must list its three traffic lifecycle events; got {events!r}")
    assert events["BeforeAllowTraffic"] == "Succeeded", (
        f"the hook before the shift ran ahead of the stop; got {events!r}")
    for hook in ("AllowTraffic", "AfterAllowTraffic"):
        assert events[hook] in UNSUCCEEDED, (
            f"after the stop, {hook} must end in one of {sorted(UNSUCCEEDED)}; got {events!r}")
    assert target.get("status") in UNSUCCEEDED, (
        f"the alias target of a stopped deployment must end in one of {sorted(UNSUCCEEDED)}; "
        f"got {target.get('status')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
