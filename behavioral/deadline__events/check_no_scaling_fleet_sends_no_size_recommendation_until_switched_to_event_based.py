"""no-scaling-fleet-sends-no-size-recommendation-until-switched-to-event-based."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "no-scaling-fleet-sends-no-size-recommendation-until-switched-to-event-based"
GROUP = "fleet-scaling-events"
SERVICES = ["deadline", "events"]

_TAG = {"sim2real": CHECK}
_DETAIL_TYPE = "Fleet Size Recommendation Change"
_MAX_WORKERS = 1
_STATE_WAIT_S = 300.0
_EVENT_WAIT_S = 420.0


def _gone_ok(undo, *codes: str):
    """Cleanup wrapper: ``undo()`` may answer only the resource's own not-found ``codes``."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _wait_s(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(10.0, min(want, left - 120.0))


def _until(ctx, read, done, label: str, want: float = _STATE_WAIT_S):
    """Repeat ``read()`` until ``done`` accepts it; raise with the last value when time runs out."""
    deadline = time.monotonic() + _wait_s(ctx, want)
    nap = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{label}: never reached; last read {value!r}")
        time.sleep(nap)
        nap = min(2.0, nap * 1.5)


def _with_retry(call, codes: tuple[str, ...], tries: int = 8):
    """``call()`` repeated with backoff while it answers one of ``codes`` (IAM or farm settling)."""
    nap = 2.0
    for n in range(tries):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or n == tries - 1:
                raise
        time.sleep(nap)
        nap = min(16.0, nap * 2)
    raise AssertionError("unreachable")


def _id_of(value, prefix: str) -> str:
    """``value`` once it matches the model's ``<prefix>-`` plus 32 lowercase hex id pattern."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-[0-9a-f]{{32}}", value), (
        f"a {prefix} id should be {prefix}- and 32 hex characters; got a {type(value).__name__} "
        f"of length {len(value) if isinstance(value, str) else 0}")
    return value


def _missing(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _inbox(ctx) -> tuple[str, str]:
    """An SQS queue EventBridge may write to; returns (url, arn)."""
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-xsvc-dlev-")
    url = sqs.create_queue(QueueName=name, tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(_gone_ok(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https://\S+/{ctx.account}/{re.escape(name)}", url), (
        "the queue URL should end in this account and the queue name sent")
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        "the queue ARN should name this Region, this account and the queue name sent")
    return url, arn


def _route(ctx, pattern: dict, queue_url: str, queue_arn: str) -> None:
    """A default-bus rule sending ``pattern`` matches to the queue, with the queue policy it needs."""
    events, sqs = ctx.client("events"), ctx.client("sqs")
    rule = ctx.unique_name("sim2real-xsvc-dlrule-")
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps(pattern), State="ENABLED",
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_gone_ok(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"}, "Action": "sqs:SendMessage",
        "Resource": queue_arn, "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps(policy)})
    out = events.put_targets(Rule=rule, Targets=[{"Id": "inbox", "Arn": queue_arn}])
    assert out["FailedEntryCount"] == 0, f"the rule target was refused: {out['FailedEntries']!r}"
    ctx.on_cleanup(_gone_ok(lambda: events.remove_targets(Rule=rule, Ids=["inbox"]), "ResourceNotFoundException"))


def _drain(ctx, url: str) -> list:
    """Every event body waiting on the queue now, deleted as it is read."""
    sqs = ctx.client("sqs")
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in got]


def _fleet_role(ctx, farm: str) -> str:
    """A fleet role the Deadline Cloud credentials service may assume, scoped to the farm's worker calls."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-dlfr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "credentials.deadline.amazonaws.com"},
        "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allowed = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["deadline:AssumeFleetRoleForWorker", "deadline:UpdateWorker", "deadline:UpdateWorkerSchedule",
                   "deadline:BatchGetJobEntity", "deadline:AssumeQueueRoleForWorker"],
        "Resource": f"arn:aws:deadline:{ctx.region}:{ctx.account}:farm/{farm}/*"}, {
        "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/deadline/{farm}/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="fleet-worker", PolicyDocument=json.dumps(allowed))
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(RoleName=name, PolicyName="fleet-worker"),
                            "NoSuchEntity"))
    return arn


def _reap_farm_logs(ctx, farm: str):
    """Cleanup deleting the log groups Deadline Cloud made for the farm's fleets and queues, until
    three reads in a row find none; deleting a fleet or queue leaves its group behind."""
    logs = ctx.client("logs")
    prefix = f"/aws/deadline/{farm}/"

    def reap() -> None:
        quiet, found = 0, []
        for _ in range(20):
            found = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate(
                logGroupNamePrefix=prefix) for g in page["logGroups"]]
            quiet = 0 if found else quiet + 1
            if quiet == 3:
                return
            for name in found:
                _gone_ok(lambda n=name: logs.delete_log_group(logGroupName=n), "ResourceNotFoundException")()
            time.sleep(2)
        raise AssertionError(f"{len(found)} log group(s) under the farm's prefix kept reappearing")

    return reap


def _farm(ctx, dl) -> str:
    farm = dl.create_farm(displayName=ctx.unique_name("sim2real-xsvc-farm-"), tags=_TAG)["farmId"]
    ctx.on_cleanup(_gone_ok(lambda: _with_retry(lambda: dl.delete_farm(farmId=farm), ("ConflictException",)),
                            "ResourceNotFoundException"))
    ctx.on_cleanup(_reap_farm_logs(ctx, farm))
    return _id_of(farm, "farm")


def _fleet(ctx, dl, farm: str, role_arn: str, mode: str) -> str:
    """A customer-managed fleet in ``mode``, once ACTIVE; its cleanup waits until it is gone."""
    fleet = _with_retry(lambda: dl.create_fleet(
        farmId=farm, displayName=ctx.unique_name("sim2real-xsvc-fleet-"), roleArn=role_arn,
        maxWorkerCount=_MAX_WORKERS,
        configuration=_configuration(mode),
        tags=_TAG), ("ValidationException", "AccessDeniedException"))["fleetId"]

    def drop() -> None:
        dl.delete_fleet(farmId=farm, fleetId=fleet)
        _until(ctx, lambda: _missing(lambda: dl.get_fleet(farmId=farm, fleetId=fleet)), bool, "fleet deleted")

    ctx.on_cleanup(_gone_ok(drop, "ResourceNotFoundException"))
    _id_of(fleet, "fleet")
    status = _until(ctx, lambda: dl.get_fleet(farmId=farm, fleetId=fleet)["status"],
                    lambda s: s != "CREATE_IN_PROGRESS", "fleet leaves CREATE_IN_PROGRESS")
    assert status == "ACTIVE", f"the new fleet should be ACTIVE, got {status!r}"
    return fleet


def _queue_for(ctx, dl, farm: str, fleet: str) -> str:
    """A queue served by ``fleet``; cleanup stops the association, deletes it, then the queue."""
    queue = dl.create_queue(farmId=farm, displayName=ctx.unique_name("sim2real-xsvc-queue-"),
                            jobRunAsUser={"runAs": "WORKER_AGENT_USER"}, tags=_TAG)["queueId"]

    def drop_queue() -> None:
        dl.delete_queue(farmId=farm, queueId=queue)
        _until(ctx, lambda: _missing(lambda: dl.get_queue(farmId=farm, queueId=queue)), bool, "queue deleted")

    ctx.on_cleanup(_gone_ok(drop_queue, "ResourceNotFoundException"))
    _id_of(queue, "queue")
    dl.create_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet)

    def drop_link() -> None:
        dl.update_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet,
                                          status="STOP_SCHEDULING_AND_CANCEL_TASKS")
        _until(ctx, lambda: dl.get_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet)["status"],
               lambda s: s == "STOPPED", "association stopped")
        dl.delete_queue_fleet_association(farmId=farm, queueId=queue, fleetId=fleet)

    ctx.on_cleanup(_gone_ok(drop_link, "ResourceNotFoundException"))
    return queue


def _configuration(mode: str) -> dict:
    return {"customerManaged": {"mode": mode, "workerCapabilities": {
        "vCpuCount": {"min": 1}, "memoryMiB": {"min": 1024}, "osFamily": "LINUX", "cpuArchitectureType": "x86_64"}}}


def _ready_job(ctx, dl, farm: str, queue: str) -> str:
    """A one-task echo job, requeued until the scheduler holds it READY for the queue's fleet."""
    template = json.dumps({
        "specificationVersion": "jobtemplate-2023-09", "name": "sim2real-scale-probe",
        "steps": [{"name": "only", "script": {"actions": {"onRun": {"command": "echo", "args": ["one"]}}}}],
    })
    job = dl.create_job(farmId=farm, queueId=queue, template=template, templateType="JSON",
                        priority=50)["jobId"]
    _id_of(job, "job")

    def state():
        return dl.get_job(farmId=farm, queueId=queue, jobId=job).get("taskRunStatus")

    # taskRunStatus is absent while the job is still being created.
    seen = _until(ctx, state, lambda s: s not in (None, "PENDING"), "job leaves PENDING")
    # A job judged before the new association reaches the scheduler stays NOT_COMPATIBLE until requeued.
    for _ in range(4):
        if seen != "NOT_COMPATIBLE":
            break
        dl.update_job(farmId=farm, queueId=queue, jobId=job, targetTaskRunStatus="READY")
        seen = _until(ctx, state, lambda s: s != "NOT_COMPATIBLE", "job requeued", want=30.0)
    assert seen == "READY", f"the job should be READY for the fleet, got {seen!r}"
    return job


def _growth_for(events: list, fleet: str) -> list:
    return [e for e in events if e["detail"].get("fleetId") == fleet
            and e["detail"].get("newFleetSize", 0) > e["detail"].get("oldFleetSize", 0)]


@tags("axis:negative-delivery", "cap:c4", "concern:eventing", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A NO_SCALING fleet with a READY job gets no Fleet Size Recommendation Change event while an
    event-based twin with the same work gets one; switching the fleet to EVENT_BASED_AUTO_SCALING
    with UpdateFleet makes Deadline Cloud send the withheld recommendation for it.

    Reference: https://docs.aws.amazon.com/deadline-cloud/latest/developerguide/create-auto-scaling.html
    Reference: https://docs.aws.amazon.com/deadline-cloud/latest/developerguide/events-detail-reference.html
    """
    dl = ctx.client("deadline")
    url, queue_arn = _inbox(ctx)
    farm = _farm(ctx, dl)
    _route(ctx, {"source": ["aws.deadline"], "detail-type": [_DETAIL_TYPE], "detail": {"farmId": [farm]}},
           url, queue_arn)
    role_arn = _fleet_role(ctx, farm)
    still = _fleet(ctx, dl, farm, role_arn, "NO_SCALING")
    scaled = _fleet(ctx, dl, farm, role_arn, "EVENT_BASED_AUTO_SCALING")
    assert still != scaled, "the two fleets should carry distinct fleet ids"
    still_queue = _queue_for(ctx, dl, farm, still)
    scaled_queue = _queue_for(ctx, dl, farm, scaled)
    assert still_queue != scaled_queue, "the two queues should carry distinct queue ids"

    _ready_job(ctx, dl, farm, still_queue)
    _ready_job(ctx, dl, farm, scaled_queue)
    seen: list = []

    def pull() -> list:
        seen.extend(_drain(ctx, url))
        return seen

    began = time.monotonic()
    _until(ctx, lambda: _growth_for(pull(), scaled), bool, "the event-based twin's recommendation", want=_EVENT_WAIT_S)
    latency = time.monotonic() - began
    # Hold the absence for three times the twin's own delivery latency, at least 30 s.
    hold_until = time.monotonic() + max(30.0, 3.0 * latency)
    while time.monotonic() < hold_until:
        pull()
    sqs = ctx.client("sqs")

    def emptied() -> bool:
        # A second observable: SQS reports nothing waiting or in flight once every delivery is read.
        pull()
        depth = sqs.get_queue_attributes(
            QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
        )["Attributes"]
        return depth == {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}

    _until(ctx, emptied, bool, "the event queue reads empty after the hold", want=120.0)
    withheld = [e["detail"] for e in seen if e["detail"].get("fleetId") == still]
    assert withheld == [], f"a NO_SCALING fleet should get no size recommendation, got {withheld!r}"
    mode = dl.get_fleet(farmId=farm, fleetId=still)["configuration"]["customerManaged"]["mode"]
    assert mode == "NO_SCALING", f"the withheld fleet should still read NO_SCALING, got {mode!r}"

    dl.update_fleet(farmId=farm, fleetId=still, configuration=_configuration("EVENT_BASED_AUTO_SCALING"))
    status = _until(ctx, lambda: dl.get_fleet(farmId=farm, fleetId=still)["status"],
                    lambda s: s not in ("UPDATE_IN_PROGRESS",), "fleet update settles")
    assert status == "ACTIVE", f"the switched fleet should be ACTIVE, got {status!r}"
    grew = _until(ctx, lambda: _growth_for(pull(), still), bool, "the switched fleet's recommendation",
                  want=_EVENT_WAIT_S)
    detail = grew[0]["detail"]
    workers = dl.get_fleet(farmId=farm, fleetId=still)["workerCount"]
    assert detail["farmId"] == farm, "the recommendation should name the fleet's own farm"
    assert detail["oldFleetSize"] == workers == 0, (
        f"oldFleetSize should be the actual worker count 0; event {detail['oldFleetSize']!r}, fleet {workers!r}")
    assert 1 <= detail["newFleetSize"] <= _MAX_WORKERS, (
        f"newFleetSize should be within 1..{_MAX_WORKERS}, got {detail['newFleetSize']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
