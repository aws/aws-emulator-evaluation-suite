"""pause-hook-rollback-emits-hook-failed-and-keeps-the-first-revision."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pause-hook-rollback-emits-hook-failed-and-keeps-the-first-revision"
GROUP = "deployment-hooks"
SERVICES = ["ecs", "events", "sqs"]

# AWS-published Amazon Linux 2023 image, pinned by digest; desiredCount 0 never starts it.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_DETAIL_TYPE = "ECS Hook State Change"
_PROBE_SOURCE = "sim2real.hookprobe"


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


def _until(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; on timeout raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {value!r}")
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


@tags("axis:happy-path", "cap:c4", "concern:eventing", "plane:control")
def run(ctx) -> None:
    """ContinueServiceDeployment with ROLLBACK at a pause emits HOOK_FAILED for that pause's hookId,
    the deployment ends ROLLBACK_SUCCESSFUL and the service stays on its previous revision.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/pause-lifecycle-hooks.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ecs_hook_state_change_events.html
    """
    ecs = ctx.client("ecs")
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    cluster = ctx.unique_name("sim2real-xsvc-hookrb-")
    cluster_arn = ecs.create_cluster(
        clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}]
    )["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    rule = ctx.unique_name("sim2real-xsvc-hookrb-rule-")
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
    family = ctx.unique_name("sim2real-xsvc-hookrb-td-")
    revisions = []
    for seconds in ("60", "120"):
        arn = ecs.register_task_definition(
            family=family, requiresCompatibilities=["FARGATE"], networkMode="awsvpc", cpu="256", memory="512",
            containerDefinitions=[{"name": "idle", "image": _IMAGE, "essential": True, "command": ["sleep", seconds]}],
            tags=[{"key": "sim2real", "value": CHECK}],
        )["taskDefinition"]["taskDefinitionArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: ecs.delete_task_definitions(taskDefinitions=[a]), "ClientException"))
        ctx.on_cleanup(_teardown(lambda a=arn: ecs.deregister_task_definition(taskDefinition=a), "ClientException"))
        revisions.append(arn)
    first_rev, second_rev = revisions

    service = ctx.unique_name("hookrb-svc-")
    ecs.create_service(
        cluster=cluster, serviceName=service, taskDefinition=first_rev, desiredCount=0, launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": list(net.subnet_ids)[:1], "securityGroups": [net.security_group_id],
            "assignPublicIp": "ENABLED"}},
        deploymentConfiguration={"strategy": "BLUE_GREEN", "bakeTimeInMinutes": 0},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_service(ecs, cluster, service))

    def _deployments() -> list:
        return [d["serviceDeploymentArn"]
                for d in ecs.list_service_deployments(cluster=cluster, service=service)["serviceDeployments"]]

    def _status(arn: str) -> str:
        found = ecs.describe_service_deployments(serviceDeploymentArns=[arn])
        assert found["failures"] == [], f"describing the deployment failed: {found['failures']!r}"
        return found["serviceDeployments"][0]["status"]

    initial = _until(_deployments, lambda arns: len(arns) == 1, "the service's first deployment", 90)[0]
    _until(lambda: _status(initial), lambda s: s == "SUCCESSFUL", "the first deployment to succeed", 300)

    ecs.update_service(
        cluster=cluster, service=service, taskDefinition=second_rev,
        deploymentConfiguration={"strategy": "BLUE_GREEN", "bakeTimeInMinutes": 0, "lifecycleHooks": [
            {"targetType": "PAUSE", "lifecycleStages": ["PRE_SCALE_UP"],
             "timeoutConfiguration": {"timeoutInMinutes": 30, "action": "CONTINUE"}}]},
    )
    rollout = _until(lambda: [a for a in _deployments() if a != initial], lambda arns: len(arns) == 1,
                     "the deployment of the second revision", 90)[0]

    _until(inbox.drain, lambda _: inbox.hook("HOOK_AWAITING_ACTION", stage="PRE_SCALE_UP"),
           "a HOOK_AWAITING_ACTION event for PRE_SCALE_UP", 240)
    paused = inbox.hook("HOOK_AWAITING_ACTION", stage="PRE_SCALE_UP")
    assert len({e["detail"]["hookId"] for e in paused}) == 1, f"{len(paused)} distinct pauses, expected one"
    assert paused[0]["detail"].get("serviceDeploymentArn") == rollout, (
        "the pause event names a deployment other than the second revision's"
    )
    hook_id = paused[0]["detail"].get("hookId")
    assert isinstance(hook_id, str) and hook_id.startswith("ecs-pause-") and len(hook_id) > len("ecs-pause-"), (
        f"the pause event's hookId is not ecs-pause-<id>: starts {str(hook_id)[:10]!r}, length {len(str(hook_id))}"
    )

    def _awaiting() -> list:
        found = ecs.describe_service_deployments(serviceDeploymentArns=[rollout])
        assert found["failures"] == [], f"describing the deployment failed: {found['failures']!r}"
        return [h.get("hookId") for h in found["serviceDeployments"][0].get("lifecycleHookDetails", [])
                if h.get("status") == "AWAITING_ACTION"]

    described = _until(_awaiting, lambda ids: ids, "the pause in DescribeServiceDeployments", 60)
    assert described == [hook_id], (
        f"DescribeServiceDeployments lists {len(described)} hook(s) awaiting action, none or others than the event's hookId"
    )

    ecs.continue_service_deployment(serviceDeploymentArn=rollout, hookId=hook_id, action="ROLLBACK")
    _until(lambda: _status(rollout), lambda s: s == "ROLLBACK_SUCCESSFUL",
           "the paused deployment rolled back to finish", 300)
    _until(inbox.drain, lambda _: inbox.hook("HOOK_FAILED", hook_id=hook_id),
           "HOOK_FAILED for the rolled-back pause", 180)
    stage = inbox.hook("HOOK_FAILED", hook_id=hook_id)[0]["detail"].get("lifecycleStage")
    assert stage == "PRE_SCALE_UP", f"HOOK_FAILED names stage {stage!r}, expected 'PRE_SCALE_UP'"
    current = ecs.describe_services(cluster=cluster, services=[service])["services"][0]["taskDefinition"]
    assert current == first_rev, "after the rollback the service is not on its first revision"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
