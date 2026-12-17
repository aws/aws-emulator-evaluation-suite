"""pause-hook-events-spent-hook-id-rejected-at-the-next-pause."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pause-hook-events-spent-hook-id-rejected-at-the-next-pause"
GROUP = "deployment-hooks"
SERVICES = ["ecs", "events", "sqs"]

# AWS-published Amazon Linux 2023 image, pinned by digest; desiredCount 0 never starts it.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_DETAIL_TYPE = "ECS Hook State Change"
_PROBE_SOURCE = "sim2real.hookprobe"
_SPENT = "Provided hookId is either completed, unavailable, or not associated with the given Resource ARN"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` meets; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _pause_hook_id(value, what: str) -> str:
    """Return ``value`` once it has the documented pause-hook form ``ecs-pause-<id>``."""
    prefix = "ecs-pause-"
    assert isinstance(value, str) and value.startswith(prefix) and len(value) > len(prefix), (
        f"{what} hookId is not ecs-pause-<id>: starts {str(value)[:10]!r}, length {len(str(value))}"
    )
    return value


def _until(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; on timeout raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            if isinstance(value, list) and all(isinstance(v, dict) and "detail" in v for v in value):
                value = [(v["detail"].get("eventName"), v["detail"].get("lifecycleStage")) for v in value]
            raise AssertionError(f"last read {value!r}; {what} not seen within {budget_s:.0f}s")
        time.sleep(2)


class _Inbox:
    """Every event the rule delivered to the queue, deduplicated by EventBridge event id."""

    def __init__(self, sqs, url: str):
        self.sqs, self.url, self.events = sqs, url, {}

    def drain(self) -> list:
        got = self.sqs.receive_message(QueueUrl=self.url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
        for m in got.get("Messages", []):
            body = json.loads(m["Body"])
            self.events[body["id"]] = body
            self.sqs.delete_message(QueueUrl=self.url, ReceiptHandle=m["ReceiptHandle"])
        return list(self.events.values())

    def hook(self, name: str, *, stage: str | None = None, hook_id: str | None = None) -> list:
        return [
            e for e in self.events.values()
            if e["source"] == "aws.ecs" and e["detail"].get("eventName") == name
            and (stage is None or e["detail"].get("lifecycleStage") == stage)
            and (hook_id is None or e["detail"].get("hookId") == hook_id)
        ]


def _drop_service(ecs, cluster: str, service: str) -> None:
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ServiceNotFoundException", "ServiceNotActiveException"):
            raise
    ecs.get_waiter("services_inactive").wait(
        cluster=cluster, services=[service], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


@tags("axis:rejection", "cap:c4", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Each pause hook emits its own HOOK_AWAITING_ACTION event with the hookId ECS describes; once
    continued, that hookId is refused at the next pause, which only its own hookId releases.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/pause-lifecycle-hooks.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ecs_hook_state_change_events.html
    """
    ecs = ctx.client("ecs")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    cluster = ctx.unique_name("sim2real-xsvc-hookev-")
    cluster_arn = ecs.create_cluster(
        clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}]
    )["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    rule = ctx.unique_name("sim2real-xsvc-hookev-rule-")
    rule_arn = f"arn:aws:events:{ctx.region}:{ctx.account}:rule/{rule}"
    queue_policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": f"arn:aws:sqs:{ctx.region}:{ctx.account}:{rule}",
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }
    url = sqs.create_queue(
        QueueName=rule, Attributes={"Policy": json.dumps(queue_policy)}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))

    pattern = {"source": ["aws.ecs", _PROBE_SOURCE], "detail-type": [_DETAIL_TYPE],
               "detail": {"clusterArn": [cluster_arn]}}
    got_arn = events.put_rule(
        Name=rule, EventPattern=json.dumps(pattern), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    assert got_arn == rule_arn, f"rule ARN {got_arn!r} is not the documented form for {rule!r}"
    added = events.put_targets(Rule=rule, Targets=[{"Id": "inbox", "Arn": f"arn:aws:sqs:{ctx.region}:{ctx.account}:{rule}"}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["inbox"]), "ResourceNotFoundException"))
    assert added["FailedEntryCount"] == 0, f"target not added: {added['FailedEntries']!r}"

    inbox = _Inbox(sqs, url)
    # The rule-to-queue path is proven with an event of our own before the deployment starts. A new
    # rule matches only once it is active, so the poll re-sends the probe every 15 s until one lands.
    probe_sent_at = [float("-inf")]

    def _probe_then_drain() -> list:
        if time.monotonic() - probe_sent_at[0] >= 15:
            sent = events.put_events(Entries=[{
                "Source": _PROBE_SOURCE, "DetailType": _DETAIL_TYPE,
                "Detail": json.dumps({"clusterArn": cluster_arn, "eventName": "PROBE"}),
            }])
            assert sent["FailedEntryCount"] == 0, f"probe event not accepted: {sent['Entries']!r}"
            probe_sent_at[0] = time.monotonic()
        return inbox.drain()

    _until(_probe_then_drain, lambda evs: any(e["source"] == _PROBE_SOURCE for e in evs),
           "a probe event at the queue through the rule", 120)

    net = ctx.network()
    td_arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-xsvc-hookev-td-"),
        requiresCompatibilities=["FARGATE"], networkMode="awsvpc", cpu="256", memory="512",
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "essential": True, "command": ["sleep", "60"]}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_task_definitions(taskDefinitions=[td_arn]), "ClientException"))
    ctx.on_cleanup(_teardown(lambda: ecs.deregister_task_definition(taskDefinition=td_arn), "ClientException"))

    timeout = {"timeoutInMinutes": 30, "action": "ROLLBACK"}
    service = ctx.unique_name("hookev-svc-")
    ecs.create_service(
        cluster=cluster, serviceName=service, taskDefinition=td_arn, desiredCount=0, launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": list(net.subnet_ids)[:1], "securityGroups": [net.security_group_id],
            "assignPublicIp": "ENABLED"}},
        deploymentConfiguration={"strategy": "BLUE_GREEN", "bakeTimeInMinutes": 0, "lifecycleHooks": [
            {"targetType": "PAUSE", "lifecycleStages": ["PRE_SCALE_UP"], "timeoutConfiguration": timeout},
            {"targetType": "PAUSE", "lifecycleStages": ["POST_SCALE_UP"], "timeoutConfiguration": timeout},
        ]},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_service(ecs, cluster, service))

    deployment = _until(
        lambda: ecs.list_service_deployments(cluster=cluster, service=service)["serviceDeployments"],
        lambda deps: len(deps) == 1, "the service's first deployment", 90,
    )[0]["serviceDeploymentArn"]

    def _awaiting() -> list:
        found = ecs.describe_service_deployments(serviceDeploymentArns=[deployment])
        assert found["failures"] == [], f"describing the deployment failed: {found['failures']!r}"
        return [h["hookId"] for h in found["serviceDeployments"][0].get("lifecycleHookDetails", [])
                if h.get("status") == "AWAITING_ACTION"]

    def _status() -> str:
        return ecs.describe_service_deployments(serviceDeploymentArns=[deployment])["serviceDeployments"][0]["status"]

    _until(inbox.drain, lambda _: inbox.hook("HOOK_AWAITING_ACTION", stage="PRE_SCALE_UP"),
           "a HOOK_AWAITING_ACTION event for PRE_SCALE_UP", 240)
    first_event = inbox.hook("HOOK_AWAITING_ACTION", stage="PRE_SCALE_UP")[0]["detail"]
    first = _pause_hook_id(first_event.get("hookId"), "the first pause event's")
    assert first_event.get("hookType") == "PAUSE", f"first pause event hookType {first_event.get('hookType')!r}"
    assert first_event.get("serviceDeploymentArn") == deployment, (
        "the first pause event names a deployment other than the one the service lists"
    )
    assert _until(_awaiting, lambda ids: ids, "the first pause in DescribeServiceDeployments", 60) == [first], (
        "the hookId awaiting action in DescribeServiceDeployments is not the one the event carried"
    )

    ecs.continue_service_deployment(serviceDeploymentArn=deployment, hookId=first, action="CONTINUE")
    _until(inbox.drain, lambda _: inbox.hook("HOOK_AWAITING_ACTION", stage="POST_SCALE_UP")
           and inbox.hook("HOOK_SUCCEEDED", hook_id=first),
           "HOOK_SUCCEEDED for the first pause and HOOK_AWAITING_ACTION for POST_SCALE_UP", 240)
    second = _pause_hook_id(inbox.hook("HOOK_AWAITING_ACTION", stage="POST_SCALE_UP")[0]["detail"].get("hookId"),
                            "the second pause event's")
    assert second != first, "the second pause event reused the first pause's hookId"
    _until(_awaiting, lambda ids: ids == [second], "the second event's hookId awaiting in DescribeServiceDeployments", 60)

    spent = _refused(lambda: ecs.continue_service_deployment(
        serviceDeploymentArn=deployment, hookId=first, action="CONTINUE"))
    assert spent == ("InvalidParameterException", _SPENT), (
        f"continuing with the already-continued hookId gave {spent!r}"
    )
    assert _awaiting() == [second], "the refused call released or replaced the second pause"

    ecs.continue_service_deployment(serviceDeploymentArn=deployment, hookId=second, action="CONTINUE")
    _until(_status, lambda s: s == "SUCCESSFUL", "the deployment continued at both pauses to succeed", 300)
    _until(inbox.drain, lambda _: inbox.hook("HOOK_SUCCEEDED", hook_id=second),
           "HOOK_SUCCEEDED for the second pause", 180)
    awaited = sorted(e["detail"]["hookId"] for e in inbox.hook("HOOK_AWAITING_ACTION"))
    assert awaited == sorted({first, second}), f"{len(awaited)} HOOK_AWAITING_ACTION event(s), expected 2"
    assert inbox.hook("HOOK_FAILED") == [], "a pause hook reported HOOK_FAILED on a deployment never rolled back"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
