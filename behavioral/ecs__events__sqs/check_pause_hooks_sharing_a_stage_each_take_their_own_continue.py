"""pause-hooks-sharing-a-stage-each-take-their-own-continue."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pause-hooks-sharing-a-stage-each-take-their-own-continue"
GROUP = "deployment-hooks"
SERVICES = ["ecs", "events", "sqs"]

# AWS-published base image pinned by digest; with no desired tasks it is never pulled.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_STAGE = "PRE_PRODUCTION_TRAFFIC_SHIFT"
_UNKNOWN_HOOK = "Provided hookId is either completed, unavailable, or not associated with the given Resource ARN"
_ARN = r"^arn:aws[a-z-]*:ecs:[a-z0-9-]+:\d{12}:"
_HOOK_ID = re.compile(r"^ecs-pause-[A-Za-z0-9_-]{43}$")
_FINAL = ("SUCCESSFUL", "STOPPED", "ROLLBACK_SUCCESSFUL", "ROLLBACK_FAILED")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, done, what: str, cap_s: float):
    """Poll ``read`` every 2 s until ``done(value)``, bounded by ``cap_s`` and the time left."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(min(cap_s, left - 60.0), 5.0)
    deadline = time.monotonic() + budget
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _refused(call) -> tuple[str, str]:
    """The (code, message) a call is refused with; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _drop_service(ecs, cluster: str, name: str) -> None:
    """Scale to zero, force the delete, and wait until the service reads INACTIVE."""
    try:
        ecs.delete_service(cluster=cluster, service=name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ServiceNotFoundException", "ClusterNotFoundException"):
            return
        raise
    deadline = time.monotonic() + 240
    while True:
        found = ecs.describe_services(cluster=cluster, services=[name])["services"]
        if not found or found[0]["status"] == "INACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"service {name} still {found[0]['status']!r} 240s after DeleteService")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:eventing", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Two pause hooks at one stage get distinct hookIds, each announced on EventBridge; continuing
    one leaves the deployment paused on the other, a hookId it never issued is refused, and only
    continuing the second finishes the deployment."""
    ecs = ctx.client("ecs")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    subnets = list(ctx.network().subnet_ids[:2])
    tag = [{"key": "sim2real", "value": CHECK}]

    cluster = ecs.create_cluster(clusterName=ctx.unique_name("sim2real-twohook-"), tags=tag)["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    family = ctx.unique_name("sim2real-twohook-td-")
    revisions = []
    for marker in ("one", "two"):
        td = ecs.register_task_definition(
            family=family, networkMode="awsvpc", requiresCompatibilities=["FARGATE"], cpu="256", memory="512",
            containerDefinitions=[{
                "name": "idle", "image": _IMAGE, "essential": True, "command": ["sleep", "600"],
                "environment": [{"name": "MARKER", "value": marker}],
            }],
            tags=tag,
        )["taskDefinition"]["taskDefinitionArn"]
        ctx.on_cleanup(_teardown(lambda a=td: ecs.delete_task_definitions(taskDefinitions=[a]), "ClientException"))
        ctx.on_cleanup(_teardown(lambda a=td: ecs.deregister_task_definition(taskDefinition=a), "ClientException"))
        revisions.append(td)

    service = ctx.unique_name("sim2real-twohook-svc-")
    service_arn = ecs.create_service(
        cluster=cluster, serviceName=service, taskDefinition=revisions[0], desiredCount=0, launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {"subnets": subnets, "assignPublicIp": "DISABLED"}},
        tags=tag,
    )["service"]["serviceArn"]
    ctx.on_cleanup(lambda: _drop_service(ecs, cluster, service))
    assert re.match(_ARN + r"service/[^/]+/" + re.escape(service) + "$", service_arn), (
        f"CreateService answered serviceArn {service_arn!r}"
    )

    def deployment_arns() -> set[str]:
        page = ecs.list_service_deployments(cluster=cluster, service=service)["serviceDeployments"]
        return {d["serviceDeploymentArn"] for d in page}

    def deployment(arn: str) -> dict:
        return ecs.describe_service_deployments(serviceDeploymentArns=[arn])["serviceDeployments"][0]

    first = _until(ctx, deployment_arns, lambda s: len(s) == 1, "the first deployment listing", 180)
    _until(ctx, lambda: deployment(next(iter(first)))["status"], lambda s: s in _FINAL,
           "the first deployment finishing", 420)

    queue = ctx.unique_name("sim2real-twohook-q-")
    queue_url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    rule = ctx.unique_name("sim2real-twohook-rule-")
    pattern = {"source": ["aws.ecs"], "detail-type": ["ECS Hook State Change"], "detail": {"serviceArn": [service_arn]}}
    rule_arn = events.put_rule(
        Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"}, "Action": "sqs:SendMessage",
            "Resource": queue_arn, "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    events.put_targets(Rule=rule, Targets=[{"Id": "hook-events", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, Ids=["hook-events"]),
                             "ResourceNotFoundException"))

    seen: list[dict] = []

    def drain() -> list[dict]:
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in got.get("Messages", []):
            seen.append(json.loads(msg["Body"]))
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
        return seen

    def named(event_name: str) -> dict[str, dict]:
        return {e["detail"]["hookId"]: e["detail"] for e in seen if e["detail"].get("eventName") == event_name}

    pause = {"targetType": "PAUSE", "lifecycleStages": [_STAGE],
             "timeoutConfiguration": {"timeoutInMinutes": 60, "action": "ROLLBACK"}}
    ecs.update_service(
        cluster=cluster, service=service, taskDefinition=revisions[1],
        deploymentConfiguration={"strategy": "BLUE_GREEN", "bakeTimeInMinutes": 0,
                                 "lifecycleHooks": [dict(pause), dict(pause)]},
    )
    fresh = _until(ctx, lambda: deployment_arns() - first, lambda s: len(s) == 1,
                   "the blue/green deployment listing", 180)
    dep_arn = next(iter(fresh))
    assert re.match(_ARN + r"service-deployment/[^/]+/" + re.escape(service) + r"/[A-Za-z0-9_-]+$", dep_arn), (
        f"the blue/green deployment lists serviceDeploymentArn {dep_arn!r}"
    )

    def waiting() -> list[str]:
        hooks = deployment(dep_arn).get("lifecycleHookDetails", [])
        return sorted(h["hookId"] for h in hooks if h.get("status") == "AWAITING_ACTION")

    hook_ids = _until(ctx, waiting, lambda ids: len(ids) == 2, "the deployment pausing on both hooks", 420)
    assert hook_ids[0] != hook_ids[1], f"the two pause hooks report one hookId {hook_ids[0]!r}"
    for hook_id in hook_ids:
        assert _HOOK_ID.match(hook_id), f"an issued pause hookId reads {hook_id!r}"

    _until(ctx, drain, lambda _: set(named("HOOK_AWAITING_ACTION")) >= set(hook_ids),
           "a HOOK_AWAITING_ACTION event for each hookId", 180)
    announced = named("HOOK_AWAITING_ACTION")
    assert sorted(announced) == hook_ids, (
        f"HOOK_AWAITING_ACTION events name {len(announced)} hookId(s); expected exactly the 2 the deployment reports"
    )
    for hook_id in hook_ids:
        detail = announced[hook_id]
        got = (detail.get("hookType"), detail.get("lifecycleStage"), detail.get("serviceDeploymentArn"))
        assert got == ("PAUSE", _STAGE, dep_arn), (
            f"the awaiting event reads hookType/stage {got[:2]!r} for deployment "
            f"{'the paused one' if got[2] == dep_arn else 'another'}; expected ('PAUSE', {_STAGE!r})"
        )

    first_hook, second_hook = hook_ids
    ecs.continue_service_deployment(serviceDeploymentArn=dep_arn, hookId=first_hook, action="CONTINUE")
    _until(ctx, drain, lambda _: first_hook in named("HOOK_SUCCEEDED"),
           "a HOOK_SUCCEEDED event for the continued hookId", 180)
    still = deployment(dep_arn)
    assert waiting() == [second_hook], (
        f"after continuing one hook the deployment awaits {len(waiting())} hook(s); expected only the other"
    )
    assert still["status"] == "IN_PROGRESS", (
        f"with one of two hooks continued the deployment reads {still['status']!r}, expected IN_PROGRESS"
    )
    assert second_hook not in named("HOOK_SUCCEEDED"), "the hook never continued was announced as succeeded"

    # A repeated continue of a hook already continued is accepted and changes nothing.
    again = ecs.continue_service_deployment(serviceDeploymentArn=dep_arn, hookId=first_hook, action="CONTINUE")
    assert again["serviceDeploymentArn"] == dep_arn, "the repeated continue answered for another deployment"
    repeated = deployment(dep_arn)
    assert (repeated["status"], waiting()) == ("IN_PROGRESS", [second_hook]), (
        f"repeating the first continue moved the deployment to {repeated['status']!r} "
        f"with {len(waiting())} hook(s) awaiting; expected IN_PROGRESS awaiting only the other"
    )

    # Same prefix and length as an issued hookId, so only its value is unknown to the deployment.
    prefix = "ecs-pause-"
    never_issued = prefix + (ctx.unique_name("n") * 8)[: len(first_hook) - len(prefix)]
    refused = _refused(lambda: ecs.continue_service_deployment(
        serviceDeploymentArn=dep_arn, hookId=never_issued, action="CONTINUE",
    ))
    assert refused == ("InvalidParameterException", _UNKNOWN_HOOK), (
        f"continuing with a hookId the deployment never issued answered {refused!r}"
    )
    after_refusal = deployment(dep_arn)
    assert (after_refusal["status"], waiting()) == ("IN_PROGRESS", [second_hook]), (
        f"the refused continue moved the deployment to {after_refusal['status']!r} "
        f"with {len(waiting())} hook(s) awaiting"
    )

    ecs.continue_service_deployment(serviceDeploymentArn=dep_arn, hookId=second_hook, action="CONTINUE")
    final = _until(ctx, lambda: deployment(dep_arn)["status"], lambda s: s in _FINAL,
                   "the deployment finishing after both hooks continued", 600)
    assert final == "SUCCESSFUL", f"the deployment with both hooks continued ended {final!r}"
    _until(ctx, drain, lambda _: second_hook in named("HOOK_SUCCEEDED"),
           "a HOOK_SUCCEEDED event for the second hookId", 180)
    assert sorted(named("HOOK_SUCCEEDED")) == hook_ids, (
        f"HOOK_SUCCEEDED events name {len(named('HOOK_SUCCEEDED'))} hookId(s); expected the 2 continued"
    )
    running = ecs.describe_services(cluster=cluster, services=[service])["services"][0]["taskDefinition"]
    assert running == revisions[1], (
        f"the service runs revision {running.rsplit(':', 1)[-1]!r} after the deployment, expected the second"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
