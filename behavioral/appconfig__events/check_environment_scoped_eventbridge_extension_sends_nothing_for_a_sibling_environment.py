"""environment-scoped-eventbridge-extension-sends-nothing-for-a-sibling-environment."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "environment-scoped-eventbridge-extension-sends-nothing-for-a-sibling-environment"
GROUP = "extension"
SERVICES = ["appconfig", "events"]

_EXT_ID = "AWS.AppConfig.DeploymentNotificationsToEventBridge"
_TAGS = {"sim2real": "appconfig-eventbridge-env-scope"}
_ID = r"[a-z0-9]{4,7}"
_DONE = ("COMPLETE", "ROLLED_BACK", "REVERTED")
_PAIR = {"On Deployment Start", "On Deployment Complete"}


def _gone_ok(fn, *missing):
    """Wrap a delete so only the listed not-found codes count as success."""

    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return undo


def _remove_rule(ev, name):
    ev.remove_targets(Rule=name, Ids=["drain"])
    ev.delete_rule(Name=name)


def _finish(ac, app_id, env_id, number, budget_s):
    """Wait for a deployment's terminal state, polling every two seconds."""
    deadline = time.monotonic() + budget_s
    while True:
        state = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id,
                                  DeploymentNumber=number)["State"]
        if state in _DONE:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"deployment {number} in {env_id!r} still {state!r}")
        time.sleep(2)


def _pull(sqs, url, wait_s=5):
    """One receive; every message is deleted and returned as a parsed event."""
    out = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=wait_s).get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        out.append(json.loads(msg["Body"]))
    return out


def _warm(ev, sqs, url, source, app_id):
    """Put canary events until the rule routes one, proving rule and target are live."""
    for _ in range(20):
        ev.put_events(Entries=[{"Source": source, "DetailType": "warm", "EventBusName": "default",
                                "Detail": json.dumps({"Application": {"Id": app_id}})}])
        if any(e["source"] == source for e in _pull(sqs, url)):
            return
    raise AssertionError("the rule never routed a canary event to its queue")


def _events_until(sqs, url, done, budget_s):
    """Gather AppConfig events until ``done(events)`` holds; raise naming what came."""
    events: list = []
    deadline = time.monotonic() + budget_s
    while not done(events):
        if time.monotonic() > deadline:
            got = sorted((e["detail"]["Environment"]["Id"], e["detail-type"]) for e in events)
            raise AssertionError(f"after {budget_s}s the queue held only {got!r}")
        events.extend(e for e in _pull(sqs, url, 10) if e["source"] == "aws.appconfig")
    return events


def _kinds_for(events, env_id, number):
    return {e["detail-type"] for e in events
            if e["detail"]["Environment"]["Id"] == env_id
            and e["detail"]["DeploymentNumber"] == number}


@tags("axis:negative-delivery", "cap:c2", "concern:eventing", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """An EventBridge extension associated to one environment reports deployments to that
    environment only: a sibling environment's deployment puts no event on the default bus until
    the sibling gets its own association, whose ARN its events then name.
    """
    ac = ctx.client("appconfig")
    ev = ctx.client("events")
    sqs = ctx.client("sqs")

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-envscope-"),
                                   Tags=_TAGS)["Id"]
    ctx.on_cleanup(_gone_ok(lambda: ac.delete_application(ApplicationId=app_id),
                            "ResourceNotFoundException"))
    assert re.fullmatch(_ID, app_id), f"application id {app_id!r} is not an AppConfig id"

    envs = []
    for label in ("watched", "sibling"):
        env_id = ac.create_environment(ApplicationId=app_id, Tags=_TAGS,
                                       Name=ctx.unique_name(f"sim2real-xsvc-{label}-"))["Id"]
        ctx.on_cleanup(_gone_ok(
            lambda e=env_id: ac.delete_environment(ApplicationId=app_id, EnvironmentId=e,
                                                   DeletionProtectionCheck="BYPASS"),
            "ResourceNotFoundException"))
        assert re.fullmatch(_ID, env_id), f"{label} environment id {env_id!r} is not an AppConfig id"
        envs.append(env_id)
    watched, sibling = envs
    assert watched != sibling, "two environments came back with one id"

    cp_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-xsvc-envscope-cp-"),
        LocationUri="hosted", Type="AWS.Freeform", Tags=_TAGS)["Id"]
    ctx.on_cleanup(_gone_ok(
        lambda: ac.delete_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=cp_id,
                                                DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert re.fullmatch(_ID, cp_id), f"profile id {cp_id!r} is not an AppConfig id"
    versions = []
    for body in (b'{"tier": "one"}', b'{"tier": "two"}'):
        v = ac.create_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=cp_id, Content=body,
            ContentType="application/json")["VersionNumber"]
        ctx.on_cleanup(_gone_ok(
            lambda n=v: ac.delete_hosted_configuration_version(
                ApplicationId=app_id, ConfigurationProfileId=cp_id, VersionNumber=n),
            "ResourceNotFoundException"))
        versions.append(v)
    first, second = versions
    assert second == first + 1, f"hosted versions were numbered {versions!r}"

    ds_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-xsvc-envscope-ds-"), DeploymentDurationInMinutes=1,
        FinalBakeTimeInMinutes=0, GrowthFactor=100, ReplicateTo="NONE", Tags=_TAGS)["Id"]
    ctx.on_cleanup(_gone_ok(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=ds_id),
                            "ResourceNotFoundException"))
    assert re.fullmatch(_ID, ds_id), f"strategy id {ds_id!r} is not an AppConfig id"

    q_name = ctx.unique_name("sim2real-xsvc-envscope-q-")
    url = sqs.create_queue(QueueName=q_name, tags=_TAGS)["QueueUrl"]
    ctx.on_cleanup(_gone_ok(lambda: sqs.delete_queue(QueueUrl=url),
                            "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(q_name)}", url), (
        f"queue URL {url!r} does not name the account and the queue")
    q_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    found = re.fullmatch(
        rf"arn:(aws[a-z-]*):sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(q_name)}", q_arn)
    assert found, f"queue ARN {q_arn!r} does not name the Region, account and queue"
    part = found.group(1)
    app_arn = f"arn:{part}:appconfig:{ctx.region}:{ctx.account}:application/{app_id}"

    rule = ctx.unique_name("sim2real-xsvc-envscope-r-")
    warm_source = f"sim2real.{rule}"
    rule_arn = ev.put_rule(Name=rule, State="ENABLED", EventPattern=json.dumps({
        "source": ["aws.appconfig", warm_source], "detail": {"Application": {"Id": [app_id]}}}),
    )["RuleArn"]
    ctx.on_cleanup(_gone_ok(lambda: _remove_rule(ev, rule), "ResourceNotFoundException"))
    assert rule_arn == f"arn:{part}:events:{ctx.region}:{ctx.account}:rule/{rule}", (
        f"rule ARN {rule_arn!r} does not name the Region, account and rule")
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": q_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    ev.put_targets(Rule=rule, Targets=[{"Id": "drain", "Arn": q_arn}])
    _warm(ev, sqs, url, warm_source, app_id)

    def associate(env_id):
        made = ac.create_extension_association(
            ExtensionIdentifier=_EXT_ID, Tags=_TAGS,
            ResourceIdentifier=f"{app_arn}/environment/{env_id}")
        ctx.on_cleanup(_gone_ok(
            lambda a=made["Id"]: ac.delete_extension_association(ExtensionAssociationId=a),
            "ResourceNotFoundException"))
        assert re.fullmatch(_ID, made["Id"]), f"association id {made['Id']!r} is not an AppConfig id"
        assert made["ResourceArn"] == f"{app_arn}/environment/{env_id}", (
            f"association bound {made['ResourceArn']!r}")
        want = f"arn:{part}:appconfig:{ctx.region}:{ctx.account}:extensionassociation/{made['Id']}"
        assert made["Arn"] == want, f"association ARN {made['Arn']!r}, expected {want!r}"
        return made["Id"], made["Arn"]

    def applied(env_id, number):
        got = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id, DeploymentNumber=number)
        return [x["ExtensionAssociationId"] for x in got.get("AppliedExtensions", [])]

    def deploy(env_id, version):
        return ac.start_deployment(
            ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=ds_id,
            ConfigurationProfileId=cp_id, ConfigurationVersion=str(version))["DeploymentNumber"]

    def budget(reserve):
        left = ctx.time_left()
        return 150.0 if left is None else max(20.0, min(150.0, left - reserve))

    # A deployment with a duration of zero may skip its action points, so each runs a minute.
    watched_id, watched_assoc = associate(watched)
    # A first watched deployment's Complete event proves AppConfig events reach the rule before
    # the deployments whose events are graded begin.
    warm_num = deploy(watched, first)
    state = _finish(ac, app_id, watched, warm_num, budget(250))
    assert state == "COMPLETE", f"first watched deployment ended {state!r}"
    _events_until(sqs, url, lambda es: "On Deployment Complete" in _kinds_for(es, watched, warm_num),
                  budget(230))
    began = time.monotonic()
    w_num = deploy(watched, second)
    s_num = deploy(sibling, first)
    # Poll the queue and both deployments together, timing each watched event from its emit point:
    # the Start event from the deployment's start, the Complete event from its COMPLETE state.
    events: list = []
    ended: dict = {}
    lags: dict = {}
    deadline = time.monotonic() + budget(200)
    while len(ended) < 2 or len(lags) < 2:
        assert time.monotonic() < deadline, (
            f"deployments ended {sorted(ended)!r}, watched events timed {sorted(lags)!r}")
        events.extend(e for e in _pull(sqs, url, 2) if e["source"] == "aws.appconfig")
        now = time.monotonic()
        for env_id, num in ((watched, w_num), (sibling, s_num)):
            if env_id not in ended:
                state = ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id,
                                          DeploymentNumber=num)["State"]
                if state in _DONE:
                    assert state == "COMPLETE", f"deployment {num} in {env_id!r} ended {state!r}"
                    ended[env_id] = now
        kinds = _kinds_for(events, watched, w_num)
        if "On Deployment Start" in kinds:
            lags.setdefault("start", now - began)
        if "On Deployment Complete" in kinds and watched in ended:
            lags.setdefault("complete", now - ended[watched])
    latency = max(lags.values())
    for e in events:
        if e["detail"]["Environment"]["Id"] == watched:
            assert e["resources"] == [watched_assoc], (
                f"watched-environment event named {e['resources']!r}, not its association")

    # Absence is held for three times the slowest watched delivery measured above.
    window = max(30.0, 3 * latency)
    held_until = time.monotonic() + window
    while time.monotonic() < held_until:
        events.extend(e for e in _pull(sqs, url, 5) if e["source"] == "aws.appconfig")
    leaked = [(e["detail-type"], e["detail"]["DeploymentNumber"]) for e in events
              if e["detail"]["Environment"]["Id"] == sibling]
    assert leaked == [], (
        f"the unassociated sibling environment produced events over {window:.0f}s: {leaked!r}")
    assert applied(watched, w_num) == [watched_id], "the watched deployment lists no association"
    assert applied(sibling, s_num) == [], "the sibling deployment applied an extension association"

    sibling_id, sibling_assoc = associate(sibling)
    assert sibling_assoc != watched_assoc, "the second association reused the first one's ARN"
    s_num2 = deploy(sibling, second)
    state = _finish(ac, app_id, sibling, s_num2, budget(40))
    assert state == "COMPLETE", f"sibling redeployment ended {state!r}"
    assert applied(sibling, s_num2) == [sibling_id], (
        "the sibling redeployment did not apply only the sibling's own association")
    later = _events_until(
        sqs, url, lambda es: "On Deployment Complete" in _kinds_for(es, sibling, s_num2), budget(15))
    for e in later:
        d = e["detail"]
        if d["Environment"]["Id"] == sibling and d["DeploymentNumber"] == s_num2:
            assert e["resources"] == [sibling_assoc], (
                f"sibling event named {e['resources']!r}, not the sibling's own association")
            assert d["ConfigurationVersion"] == str(second), (
                f"sibling event carried version {d['ConfigurationVersion']!r}, expected {second}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
