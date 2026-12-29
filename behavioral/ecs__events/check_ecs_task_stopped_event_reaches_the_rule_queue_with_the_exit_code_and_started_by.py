"""ecs-task-stopped-event-reaches-the-rule-queue-with-the-exit-code-and-started-by."""

from __future__ import annotations

import contextlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecs-task-stopped-event-reaches-the-rule-queue-with-the-exit-code-and-started-by"
GROUP = "ecs-default-bus-delivery"
SERVICES = ["ecs", "events"]
#: The beats, in order; a failure names the one it stopped in.
PHASES = ("wire", "trigger", "far_end")

SOURCE = "aws.ecs"
DETAIL_TYPE = "ECS Task State Change"
#: A task stops about 45 s after RunTask; if the rule was not yet in effect, a second task
#: covers it, each matched by the task ARN its event carries.
ATTEMPTS = 2
POLL_S = 120
#: The AWS-published Amazon Linux 2023 image index, pinned by digest.
IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)


def _delete_cluster(ecs, cluster):
    try:
        ecs.delete_cluster(cluster=cluster)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ClusterNotFoundException":
            raise


def _retire_task_definition(ecs, td):
    """Deregister the revision, then delete it; an already-deleted one is done, and a failure
    DeleteTaskDefinitions reports in its response raises."""
    try:
        status = ecs.describe_task_definition(taskDefinition=td)["taskDefinition"]["status"]
    except ClientError as exc:
        if "Unable to describe task definition" in exc.response["Error"].get("Message", ""):
            return
        raise
    if status == "DELETE_IN_PROGRESS":
        return
    if status == "ACTIVE":
        ecs.deregister_task_definition(taskDefinition=td)
    failures = ecs.delete_task_definitions(taskDefinitions=[td]).get("failures", [])
    assert not failures, f"DeleteTaskDefinitions failed for {td}: {failures!r}"


def _stop_tasks(ctx, ecs, svc):
    """Stop every task this run started that has not stopped, and wait until each has."""
    for task in svc["tasks"]:
        try:
            got = ecs.describe_tasks(cluster=svc["cluster"], tasks=[task])["tasks"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ClusterNotFoundException":
                raise
            continue
        if got and got[0]["lastStatus"] != "STOPPED":
            ecs.stop_task(cluster=svc["cluster"], task=task, reason="sim2real teardown")
        _poll(
            ctx,
            lambda t=task: ecs.describe_tasks(cluster=svc["cluster"], tasks=[t])["tasks"],
            lambda got: not got or got[0]["lastStatus"] == "STOPPED",
            300,
            f"task {task} to stop",
            2.0,
        )


def _service(ctx):
    """A cluster and a Fargate task definition whose one container exits 0."""
    ecs = ctx.client("ecs")
    name = ctx.unique_name("sim2real-ebecs-")
    cluster = ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": CHECK}])[
        "cluster"
    ]["clusterArn"]
    ctx.on_cleanup(lambda: _delete_cluster(ecs, cluster))
    td = ecs.register_task_definition(
        family=name,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        tags=[{"key": "sim2real", "value": CHECK}],
        containerDefinitions=[
            {"name": "once", "image": IMAGE, "essential": True, "command": ["true"]}
        ],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _retire_task_definition(ecs, td))
    svc = {"cluster": cluster, "td": td, "name": name, "tasks": []}
    # Registered last, so it runs first: the tasks stop before their cluster and definition go.
    ctx.on_cleanup(lambda: _stop_tasks(ctx, ecs, svc))
    return svc


def _pattern(svc):
    return {"source": [SOURCE], "detail-type": [DETAIL_TYPE],
            "detail": {"clusterArn": [svc["cluster"]]}}


def _trigger(ctx, svc, attempt):
    ecs = ctx.client("ecs")
    net = ctx.network()
    task = ecs.run_task(
        cluster=svc["cluster"],
        taskDefinition=svc["td"],
        launchType="FARGATE",
        startedBy=svc["name"],
        networkConfiguration={
            "awsvpcConfiguration": {
                "subnets": net.subnet_ids[:2],
                "securityGroups": [net.security_group_id],
                "assignPublicIp": "ENABLED",
            }
        },
    )
    assert not task["failures"], f"RunTask failures: {task['failures']!r}"
    svc["tasks"].append(task["tasks"][0]["taskArn"])


def _mine(svc, event):
    d = event.get("detail", {})
    return d.get("taskArn") in svc["tasks"] and d.get("lastStatus") == "STOPPED"


def _resources(ctx, svc):
    return None


def _assert_detail(ctx, svc, event):
    d = event["detail"]
    # The task this event is about: with a retry, an earlier task's event may arrive first.
    task = d.get("taskArn")
    assert task in svc["tasks"], f"taskArn was {task!r}, expected one of {svc['tasks']!r}"
    assert event.get("resources") == [task], f"resources were {event.get('resources')!r}"
    want = {
        "taskArn": task,
        "clusterArn": svc["cluster"],
        "taskDefinitionArn": svc["td"],
        "startedBy": svc["name"],
        "group": f"family:{svc['name']}",
        "launchType": "FARGATE",
        "lastStatus": "STOPPED",
        "desiredStatus": "STOPPED",
        "stopCode": "EssentialContainerExited",
    }
    got = {k: d.get(k) for k in want}
    assert got == want, f"detail fields were {got!r}, expected {want!r}"
    containers = [(c.get("name"), c.get("exitCode"), c.get("lastStatus")) for c in d["containers"]]
    assert containers == [("once", 0, "STOPPED")], f"containers were {containers!r}"


_TAG = {"Key": "sim2real", "Value": CHECK}
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _budget(ctx, want_s, reserve_s=45.0):
    """``want_s``, cut to end ``reserve_s`` before the runner stops this check or teardown."""
    left = ctx.time_left()
    return want_s if left is None else max(0.0, min(want_s, left - reserve_s))


def _poll(ctx, read, done, budget_s, what, interval_s=2.0):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    budget = _budget(ctx, budget_s)
    deadline = time.monotonic() + budget
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget:.0f}s")
        time.sleep(interval_s)
        value = read()
    return value


class _PhaseError(Exception):
    """A non-assertion failure inside a phase, re-raised with the phase's name."""


class _Journal:
    """Phase attribution for an engine that records one verdict per check (rides in the message)."""

    def __init__(self, phases):
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur, tag = name, f"[phase {i}/{len(self.phases)} {name}]"
        print(f"  {tag}", flush=True)  # noqa: T201
        try:
            yield
        except AssertionError as exc:
            self.log.append((name, "MISMATCH", time.monotonic() - t0))
            raise AssertionError(f"{tag} {exc}") from exc
        except Exception as exc:
            self.log.append((name, "ERROR", time.monotonic() - t0))
            raise _PhaseError(f"{tag} {type(exc).__name__}: {exc}") from exc
        self.log.append((name, "PASS", time.monotonic() - t0))

    def dump(self):
        line = " ".join(f"{n}={v}/{s:.0f}s" for n, v, s in self.log)
        print(f"  [phases] {line}", flush=True)  # noqa: T201
        if len(self.log) < len(self.phases):
            depth = f"{len(self.log)}/{len(self.phases)} (stopped in {self.cur!r})"
            print(f"  [phases] DEPTH_REACHED={depth}", flush=True)  # noqa: T201


def _gone(fn, *codes):
    """A teardown running ``fn()`` that treats only the resource's own not-found codes as done."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _queue(ctx, sqs, name):
    """(url, arn) of a new standard queue, deleted at teardown."""
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=url), *_QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    return url, arn


def _queue_policy(ctx, sqs, url, statement):
    """Set the queue's policy to one statement; teardown removes it before the queue goes."""
    policy = {"Version": "2012-10-17", "Statement": [statement]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    ctx.on_cleanup(
        _gone(
            lambda: sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": ""}),
            *_QUEUE_GONE,
        )
    )


def _events_may_send(queue_arn, rule_arn):
    return {
        "Effect": "Allow",
        "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
    }


def _drain(ctx, url, seen):
    """Move every message now on the queue into ``seen`` as (event, attributes), by message id."""
    sqs = ctx.client("sqs")
    while True:
        msgs = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1, MessageAttributeNames=["All"]
        ).get("Messages", [])
        if not msgs:
            return
        for m in msgs:
            attrs = {k: v.get("StringValue") for k, v in (m.get("MessageAttributes") or {}).items()}
            seen[m["MessageId"]] = (json.loads(m["Body"]), attrs)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])


def _wire(ctx, svc):
    """A default-bus rule for ``_pattern(svc)`` whose one target is a new queue that admits it."""
    sqs = ctx.client("sqs")
    events = ctx.client("events")
    base = ctx.unique_name("sim2real-eb-")
    url, arn = _queue(ctx, sqs, base)
    partition = svc["partition"] = arn.split(":")[1]
    rule = base + "-rule"
    rule_arn = f"arn:{partition}:events:{ctx.region}:{ctx.account}:rule/{rule}"
    _queue_policy(ctx, sqs, url, _events_may_send(arn, rule_arn))
    got = events.put_rule(Name=rule, EventPattern=json.dumps(_pattern(svc)), Tags=[_TAG])["RuleArn"]
    ctx.on_cleanup(_gone(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    assert got == rule_arn, f"PutRule returned {got!r}, expected {rule_arn!r}"
    put = events.put_targets(Rule=rule, Targets=[{"Id": "queue", "Arn": arn}])
    ctx.on_cleanup(
        _gone(lambda: events.remove_targets(Rule=rule, Ids=["queue"]), "ResourceNotFoundException")
    )
    assert put["FailedEntryCount"] == 0, f"the queue target was refused: {put['FailedEntries']!r}"
    return {"url": url, "arn": arn, "rule_arn": rule_arn}


def _deliver(ctx, svc, wire, url):
    """Fire the trigger (again, up to ATTEMPTS times) until an event ``_mine`` accepts reaches
    ``url``; return (event, message attributes, seconds from the last trigger to its receipt).
    """
    seen = {}
    for attempt in range(ATTEMPTS):
        fired = time.monotonic()
        _trigger(ctx, svc, attempt)
        deadline = fired + _budget(ctx, POLL_S)
        while True:
            _drain(ctx, url, seen)
            hits = [(e, a) for e, a in seen.values() if _mine(svc, e)]
            if hits:
                event, attrs = hits[0]
                latency = time.monotonic() - fired
                print(f"  [latency] {latency:.1f}s attempt={attempt + 1}", flush=True)  # noqa: T201
                print(f"  [event] {json.dumps(event, sort_keys=True)}", flush=True)  # noqa: T201
                print(f"  [attributes] {json.dumps(attrs, sort_keys=True)}", flush=True)  # noqa: T201
                return event, attrs, latency
            if time.monotonic() > deadline:
                break
            time.sleep(1)
    got = sorted({(e.get("source"), e.get("detail-type")) for e, _ in seen.values()})
    last = json.dumps([e.get("detail") for e, _ in seen.values()][-1:])[:400]
    raise AssertionError(
        f"no {DETAIL_TYPE!r} event for this run reached the queue after {ATTEMPTS} trigger(s); "
        f"it held {len(seen)} message(s) of {got!r}, the last with detail {last}"
    )


def _assert_envelope(ctx, svc, event):
    """The envelope every AWS service event carries, for this run's source and detail type."""
    assert event.get("source") == SOURCE, f"source was {event.get('source')!r}"
    assert event.get("detail-type") == DETAIL_TYPE, f"detail-type was {event.get('detail-type')!r}"
    assert event.get("version") == "0", f"version was {event.get('version')!r}"
    assert event.get("account") == ctx.account, "account was not the caller's account"
    assert event.get("region") == ctx.region, f"region was {event.get('region')!r}"
    assert isinstance(event.get("id"), str) and event["id"], f"id was {event.get('id')!r}"
    assert isinstance(event.get("time"), str) and event["time"].endswith("Z"), (
        f"time was {event.get('time')!r}"
    )
    want = _resources(ctx, svc)
    if want is not None:
        assert event.get("resources") == want, (
            f"resources were {event.get('resources')!r}, expected {want!r}"
        )


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:e2e", "concern:eventing", "dp:api", "edge:ecs>events:deliver", "plane:data")
def run(ctx) -> None:
    """A Fargate task whose only container exits 0 puts an ECS Task State Change event with
    lastStatus STOPPED on the default bus; the rule's queue receives it with the task, cluster,
    task definition, startedBy, stop code and the container's exit code.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ecs_task_events.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-resource-based.html
    """
    j = _Journal(PHASES)
    try:
        with j.phase("wire"):
            svc = _service(ctx)
            wire = _wire(ctx, svc)
        with j.phase("trigger"):
            event, _, _ = _deliver(ctx, svc, wire, wire["url"])
        with j.phase("far_end"):
            _assert_envelope(ctx, svc, event)
            _assert_detail(ctx, svc, event)
    finally:
        j.dump()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
