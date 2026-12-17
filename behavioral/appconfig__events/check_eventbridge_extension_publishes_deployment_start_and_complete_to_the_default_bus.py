"""eventbridge-extension-publishes-deployment-start-and-complete-to-the-default-bus."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eventbridge-extension-publishes-deployment-start-and-complete-to-the-default-bus"
GROUP = "extension"
SERVICES = ["appconfig", "events"]

_EXTENSION = "AWS.AppConfig.DeploymentNotificationsToEventBridge"
_LABEL = {"sim2real": "appconfig-eventbridge-extension"}
_ID = r"[a-z0-9]{4,7}"
_WANTED = {"On Deployment Start": "OnDeploymentStart", "On Deployment Complete": "OnDeploymentComplete"}


def _swallow_missing(undo, *codes):
    """A teardown that treats only the resource's own not-found codes as already gone."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _drop_rule(ev, rule):
    """Detach the rule's target, then delete the rule itself."""
    ev.remove_targets(Rule=rule, Ids=["inbox"])
    ev.delete_rule(Name=rule)


def _settle_deployment(ac, app_id, env_id, number, budget_s):
    """Poll a deployment until it reaches a terminal state and return that state."""
    deadline = time.monotonic() + budget_s
    while True:
        state = ac.get_deployment(
            ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number
        )["State"]
        if state in ("COMPLETE", "ROLLED_BACK", "REVERTED"):
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} still {state!r} after {budget_s}s")
        time.sleep(2)


def _prime(ev, sqs, url, source, app_id, budget_s):
    """Send canary events until one reaches the queue, so the rule and target are live."""
    deadline = time.monotonic() + budget_s
    for _ in range(20):
        ev.put_events(Entries=[{
            "Source": source, "DetailType": "canary", "EventBusName": "default",
            "Detail": json.dumps({"Application": {"Id": app_id}}),
        }])
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in got.get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            if json.loads(msg["Body"])["source"] == source:
                return
        if time.monotonic() > deadline:
            break
    raise AssertionError(f"no canary event reached the rule's queue within {budget_s}s")


def _collect(sqs, url, number, want, budget_s):
    """Drain the queue until deployment ``number`` has every detail-type in ``want``; return its
    events by type."""
    seen: dict = {}
    deadline = time.monotonic() + budget_s
    while not want <= set(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget_s:.0f}s deployment {number} delivered "
                                 f"{sorted(seen)!r}, expected {sorted(want)!r}")
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
        for msg in got.get("Messages", []):
            event = json.loads(msg["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            if event["source"] == "aws.appconfig" and event["detail"]["DeploymentNumber"] == number:
                seen.setdefault(event["detail-type"], []).append(event)
    return seen


def _wait_s(ctx, reserve, cap):
    """A wait bounded by the check's remaining time, keeping ``reserve`` seconds for what follows."""
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - reserve))


@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The AWS-authored EventBridge extension, associated to an application, puts an On Deployment
    Start and an On Deployment Complete event on the default bus that name the association and the
    deployed application, environment, profile, deployment number and version.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/working-with-appconfig-extensions-about-predefined-notification-eventbridge.html
    """
    ac = ctx.client("appconfig")
    ev = ctx.client("events")
    sqs = ctx.client("sqs")

    app_name = ctx.unique_name("sim2real-xsvc-ebext-app-")
    app = ac.create_application(Name=app_name, Tags=_LABEL)
    app_id = app["Id"]
    ctx.on_cleanup(_swallow_missing(lambda: ac.delete_application(ApplicationId=app_id),
                                    "ResourceNotFoundException"))
    assert re.fullmatch(_ID, app_id), f"application id {app_id!r} is not an AppConfig id"

    env_name = ctx.unique_name("sim2real-xsvc-ebext-env-")
    env_id = ac.create_environment(ApplicationId=app_id, Name=env_name, Tags=_LABEL)["Id"]
    ctx.on_cleanup(_swallow_missing(
        lambda: ac.delete_environment(ApplicationId=app_id, EnvironmentId=env_id,
                                      DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert re.fullmatch(_ID, env_id), f"environment id {env_id!r} is not an AppConfig id"

    prof_name = ctx.unique_name("sim2real-xsvc-ebext-prof-")
    prof_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=prof_name, LocationUri="hosted", Type="AWS.Freeform", Tags=_LABEL
    )["Id"]
    ctx.on_cleanup(_swallow_missing(
        lambda: ac.delete_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=prof_id,
                                                DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert re.fullmatch(_ID, prof_id), f"profile id {prof_id!r} is not an AppConfig id"

    version = ac.create_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=prof_id,
        Content=json.dumps({"banner": "on"}).encode(), ContentType="application/json",
    )["VersionNumber"]
    ctx.on_cleanup(_swallow_missing(
        lambda: ac.delete_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=prof_id, VersionNumber=version),
        "ResourceNotFoundException"))
    assert isinstance(version, int) and version >= 1, f"hosted version number was {version!r}"

    # A deployment with a duration of zero may skip its action points, so this one runs a minute.
    strategy_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-ebext-strat-"), DeploymentDurationInMinutes=1,
        FinalBakeTimeInMinutes=0, GrowthFactor=100, ReplicateTo="NONE", Tags=_LABEL,
    )["Id"]
    ctx.on_cleanup(_swallow_missing(
        lambda: ac.delete_deployment_strategy(DeploymentStrategyId=strategy_id),
        "ResourceNotFoundException"))
    assert re.fullmatch(_ID, strategy_id), f"strategy id {strategy_id!r} is not an AppConfig id"

    queue_name = ctx.unique_name("sim2real-xsvc-ebext-q-")
    queue_url = sqs.create_queue(QueueName=queue_name, tags=_LABEL)["QueueUrl"]
    ctx.on_cleanup(_swallow_missing(lambda: sqs.delete_queue(QueueUrl=queue_url),
                                    "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(queue_name)}", queue_url), (
        f"queue URL {queue_url!r} does not name the account and the queue")
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    shape = re.fullmatch(
        rf"arn:(aws[a-z-]*):sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(queue_name)}",
        queue_arn)
    assert shape, f"queue ARN {queue_arn!r} does not name the Region, account and queue"
    partition = shape.group(1)
    app_arn = f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:application/{app_id}"

    rule = ctx.unique_name("sim2real-xsvc-ebext-rule-")
    canary = f"sim2real.{rule}"
    pattern = {"source": ["aws.appconfig", canary], "detail": {"Application": {"Id": [app_id]}}}
    rule_arn = ev.put_rule(Name=rule, EventPattern=json.dumps(pattern), State="ENABLED")["RuleArn"]
    ctx.on_cleanup(_swallow_missing(lambda: _drop_rule(ev, rule), "ResourceNotFoundException"))
    assert rule_arn == f"arn:{partition}:events:{ctx.region}:{ctx.account}:rule/{rule}", (
        f"rule ARN {rule_arn!r} does not name the Region, account and rule")
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps(policy)})
    ev.put_targets(Rule=rule, Targets=[{"Id": "inbox", "Arn": queue_arn}])

    assoc = ac.create_extension_association(
        ExtensionIdentifier=_EXTENSION, ResourceIdentifier=app_arn, Tags=_LABEL
    )
    assoc_id = assoc["Id"]
    ctx.on_cleanup(_swallow_missing(
        lambda: ac.delete_extension_association(ExtensionAssociationId=assoc_id),
        "ResourceNotFoundException"))
    assert re.fullmatch(_ID, assoc_id), f"association id {assoc_id!r} is not an AppConfig id"
    assert assoc["ResourceArn"] == app_arn, f"association bound {assoc['ResourceArn']!r}, not the app"
    assoc_arn = assoc["Arn"]
    assert assoc_arn == f"arn:{partition}:appconfig:{ctx.region}:{ctx.account}:extensionassociation/{assoc_id}", (
        f"association ARN {assoc_arn!r} does not name its own id")

    _prime(ev, sqs, queue_url, canary, app_id, 120.0)

    def deploy():
        dep = ac.start_deployment(
            ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=strategy_id,
            ConfigurationProfileId=prof_id, ConfigurationVersion=str(version),
        )
        applied = [x.get("ExtensionAssociationId") for x in dep.get("AppliedExtensions", [])]
        assert applied == [assoc_id], (
            f"the deployment applied extension associations {applied!r}, expected only the one created")
        state = _settle_deployment(ac, app_id, env_id, dep["DeploymentNumber"],
                                   _wait_s(ctx, 150, 150))
        assert state == "COMPLETE", f"deployment ended {state!r}, expected 'COMPLETE'"
        return dep["DeploymentNumber"]

    # A first deployment's Complete event proves AppConfig events reach the rule before the
    # deployment whose Start and Complete events are graded begins.
    first = deploy()
    _collect(sqs, queue_url, first, {"On Deployment Complete"}, _wait_s(ctx, 120, 120))
    number = deploy()
    assert number == first + 1, f"deployments were numbered {first} then {number}"
    seen = _collect(sqs, queue_url, number, set(_WANTED), _wait_s(ctx, 30, 120))

    for detail_type, kind in _WANTED.items():
        event = seen[detail_type][0]
        assert event["source"] == "aws.appconfig", f"event source was {event['source']!r}"
        assert event["account"] == ctx.account, "event account is not the deploying account"
        assert event["region"] == ctx.region, f"event region was {event['region']!r}"
        assert event["resources"] == [assoc_arn], (
            f"{detail_type} resources were {event['resources']!r}, expected only the association ARN")
        detail = event["detail"]
        assert detail["Type"] == kind, f"{detail_type} carried Type {detail['Type']!r}, expected {kind!r}"
        assert detail["Application"] == {"Id": app_id, "Name": app_name}, (
            f"{detail_type} Application was {detail['Application']!r}")
        assert detail["Environment"] == {"Id": env_id, "Name": env_name}, (
            f"{detail_type} Environment was {detail['Environment']!r}")
        assert detail["ConfigurationProfile"] == {"Id": prof_id, "Name": prof_name}, (
            f"{detail_type} ConfigurationProfile was {detail['ConfigurationProfile']!r}")
        assert detail["ConfigurationVersion"] == str(version), (
            f"{detail_type} ConfigurationVersion was {detail['ConfigurationVersion']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
