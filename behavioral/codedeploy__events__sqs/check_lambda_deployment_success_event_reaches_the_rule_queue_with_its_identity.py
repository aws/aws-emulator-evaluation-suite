"""lambda-deployment-success-event-reaches-the-rule-queue-with-its-identity."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-deployment-success-event-reaches-the-rule-queue-with-its-identity"
GROUP = "deployment-events"
SERVICES = ["codedeploy", "events", "sqs"]

_DETAIL_TYPE = "CodeDeploy Deployment State-change Notification"
_TERMINAL = ("Succeeded", "Failed", "Stopped")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three consecutive reads find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(2.0)


def _wait_for(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise with the last value once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last {value!r}")
        time.sleep(2.0)


def _role(ctx, prefix: str, principal: str, statements: list | None) -> str:
    """A role ``principal`` may assume, with ``statements`` as its only inline policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name(prefix)[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="inline",
                            PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                       "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return arn


def _zip(marker: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", f"def handler(event, context):\n    return {marker!r}\n")
    return buf.getvalue()


def _function_versions(ctx, lam, count: int):
    """A function with ``count`` published versions and an alias on the first one."""
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-cdev-fn-")[:64]
    role = _role(ctx, "sim2real-xsvc-cdev-fnrole-", "lambda.amazonaws.com", None)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Role=role,
                                Handler="app.handler", Code={"ZipFile": _zip("release-1")},
                                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    versions = []
    for n in range(1, count + 1):
        if n > 1:
            _wait_for(lambda: lam.get_function_configuration(FunctionName=fn),
                      lambda c: c.get("LastUpdateStatus") == "Successful", "code update", 120)
            lam.update_function_code(FunctionName=fn, ZipFile=_zip(f"release-{n}"))
        _wait_for(lambda: lam.get_function_configuration(FunctionName=fn),
                  lambda c: c.get("State") == "Active" and c.get("LastUpdateStatus") == "Successful",
                  "function ready", 120)
        versions.append(lam.publish_version(FunctionName=fn)["Version"])
    alias = "live"
    lam.create_alias(FunctionName=fn, Name=alias, FunctionVersion=versions[0])
    ctx.on_cleanup(_teardown(lambda: lam.delete_alias(FunctionName=fn, Name=alias),
                             "ResourceNotFoundException"))
    return fn, alias, versions


def _codedeploy_role(ctx) -> str:
    """The service role CodeDeploy shifts this check's function aliases with."""
    fns = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:sim2real-xsvc-cdev-fn-*"
    return _role(ctx, "sim2real-xsvc-cdev-cdrole-", "codedeploy.amazonaws.com", [{
        "Effect": "Allow",
        "Action": ["lambda:GetAlias", "lambda:UpdateAlias", "lambda:GetFunction",
                   "lambda:GetProvisionedConcurrencyConfig", "lambda:InvokeFunction"],
        "Resource": fns,
    }])


def _deployment_group(ctx, cd, role: str, app: str, config: str):
    """Lambda application ``app`` and a traffic-shifting deployment group."""
    cd.create_application(applicationName=app, computePlatform="Lambda",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))
    group = ctx.unique_name("sim2real-xsvc-cdev-dg-")
    for attempt in range(10):
        try:
            cd.create_deployment_group(
                applicationName=app, deploymentGroupName=group, serviceRoleArn=role,
                deploymentConfigName=config,
                deploymentStyle={"deploymentType": "BLUE_GREEN",
                                 "deploymentOption": "WITH_TRAFFIC_CONTROL"},
                tags=[{"Key": "sim2real", "Value": CHECK}])
            break
        except ClientError as exc:
            # CodeDeploy refuses a role it cannot assume yet; IAM propagation has no signal.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=group),
        "ApplicationDoesNotExistException", "DeploymentGroupDoesNotExistException"))
    # fixed-wait: IAM propagation; a deployment started on a role CodeDeploy's workers cannot
    # see yet fails, and IAM exposes no signal that the role is visible to them.
    time.sleep(10)
    return app, group


def _rule_queue(ctx, pattern: dict) -> str:
    """A queue receiving what a default-bus rule with ``pattern`` matches; returns its URL."""
    sqs = ctx.client("sqs")
    events = ctx.client("events")
    qname = ctx.unique_name("sim2real-xsvc-cdev-q-")[:80]
    url = sqs.create_queue(QueueName=qname, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    qarn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    rule = ctx.unique_name("sim2real-xsvc-cdev-rule-")[:64]
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": qarn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    events.put_targets(Rule=rule, Targets=[{"Id": "queue", "Arn": qarn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["queue"]),
                             "ResourceNotFoundException"))
    return url


def _drain(sqs, url: str) -> list:
    """Every event body one short receive returns, deleted after reading."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    bodies = []
    for msg in got.get("Messages", []):
        bodies.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


def _appspec(fn: str, alias: str, current: str, target: str) -> str:
    return json.dumps({"version": 0.0, "Resources": [{"target": {
        "Type": "AWS::Lambda::Function",
        "Properties": {"Name": fn, "Alias": alias, "CurrentVersion": current,
                       "TargetVersion": target}}}]})


@tags("axis:happy-path", "cap:c4", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Lambda deployment that succeeds publishes a SUCCESS state-change event on the default
    bus, and a rule matching its application delivers it to a queue naming that deployment.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/monitoring-cloudwatch-events.html
    """
    cd = ctx.client("codedeploy")
    lam = ctx.client("lambda")
    role = _codedeploy_role(ctx)
    sqs = ctx.client("sqs")

    app = ctx.unique_name("sim2real-xsvc-cdev-app-")
    # The rule goes first so it is in force well before the deployment starts.
    url = _rule_queue(ctx, {"source": ["aws.codedeploy"], "detail-type": [_DETAIL_TYPE],
                            "detail": {"application": [app]}})
    fn, alias, (v1, v2) = _function_versions(ctx, lam, 2)
    app, group = _deployment_group(ctx, cd, role, app, "CodeDeployDefault.LambdaAllAtOnce")

    dep = cd.create_deployment(
        applicationName=app, deploymentGroupName=group,
        revision={"revisionType": "AppSpecContent",
                  "appSpecContent": {"content": _appspec(fn, alias, v1, v2)}})["deploymentId"]
    assert re.fullmatch(r"d-[A-Z0-9]{9}", dep), (
        f"CreateDeployment returned a deploymentId of length {len(dep)} not shaped d-<9 alnum>")
    left = ctx.time_left()
    left = 900.0 if left is None else left
    info = _wait_for(lambda: cd.get_deployment(deploymentId=dep)["deploymentInfo"],
                     lambda i: i.get("status") in _TERMINAL, "deployment end",
                     max(30.0, min(420.0, left - 120)))
    assert info["status"] == "Succeeded", (
        f"deployment ended {info['status']!r} with {info.get('errorInformation')!r}, "
        "expected 'Succeeded'")
    live = lam.get_alias(FunctionName=fn, Name=alias)
    assert live["FunctionVersion"] == v2, (
        f"alias serves version {live['FunctionVersion']!r}, expected the target {v2!r}")

    seen: list = []
    _wait_for(lambda: seen.extend(_drain(sqs, url)) or seen,
              lambda s: any(e["detail"].get("state") == "SUCCESS" for e in s),
              "the SUCCESS event at the queue", max(30.0, min(240.0, left - 60)))
    success = [e for e in seen if e["detail"].get("state") == "SUCCESS"]
    event = success[0]
    assert event["source"] == "aws.codedeploy", f"event source {event['source']!r}"
    assert event["detail-type"] == _DETAIL_TYPE, f"detail-type {event['detail-type']!r}"
    assert event["region"] == ctx.region, (
        f"event region {event['region']!r}, expected {ctx.region!r}")
    assert event["account"] == ctx.account, "event account is not the deploying account"
    app_arn = f"arn:aws:codedeploy:{ctx.region}:{ctx.account}:application:{app}"
    group_arn = f"arn:aws:codedeploy:{ctx.region}:{ctx.account}:deploymentgroup:{app}/{group}"
    assert sorted(event["resources"]) == sorted([app_arn, group_arn]), (
        f"event resources hold {len(event['resources'])} ARN(s) that are not exactly the "
        f"application and deployment group ARNs: {[r.rsplit(':', 1)[-1] for r in event['resources']]!r}")
    detail = event["detail"]
    assert detail.get("deploymentId") == dep, (
        f"SUCCESS event names deployment of shape {str(detail.get('deploymentId'))[:2]!r}.., "
        "not the one that succeeded")
    assert (detail.get("application"), detail.get("deploymentGroup")) == (app, group), (
        f"SUCCESS event names application/group {detail.get('application')!r}/"
        f"{detail.get('deploymentGroup')!r}, expected {app!r}/{group!r}")
    others = [e for e in seen if e["detail"].get("deploymentId") != dep]
    assert not others, f"{len(others)} of {len(seen)} event(s) name another deployment"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
