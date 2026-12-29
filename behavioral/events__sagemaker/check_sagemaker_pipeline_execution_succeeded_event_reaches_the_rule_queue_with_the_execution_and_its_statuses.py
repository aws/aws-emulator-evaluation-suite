"""sagemaker-pipeline-execution-succeeded-event-reaches-the-rule-queue-with-the-execution-and-its-statuses."""

from __future__ import annotations

import contextlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sagemaker-pipeline-execution-succeeded-event-reaches-the-rule-queue-with-the-execution-and-its-statuses"
GROUP = "sagemaker-default-bus-delivery"
SERVICES = ["events", "sagemaker"]
#: The beats, in order; a failure names the one it stopped in.
PHASES = ("wire", "trigger", "far_end")


def _delete_role(iam, name):
    """Delete the role and its inline policies; a role already gone is done."""
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _role(ctx, name, principal):
    """A role only ``principal``, acting for this account, may assume, with no permissions;
    deleted at teardown."""
    iam = ctx.client("iam")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole",
                       "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}],
    }
    ctx.on_cleanup(lambda: _delete_role(iam, name))
    return iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG]
    )["Role"]["Arn"]

SOURCE = "aws.sagemaker"
DETAIL_TYPE = "SageMaker Model Building Pipeline Execution Status Change"
#: An execution of a Condition step ends within seconds: another covers a rule not yet in effect.
ATTEMPTS = 3
POLL_S = 90
DESCRIPTION = "condition-only execution"
def _token(seed):
    """An idempotency token of the 32 characters SageMaker requires at least, derived from ``seed``."""
    return seed.ljust(32, "0")[:128]


#: One Condition step on a parameter whose default takes the empty Else branch; the If branch (a
#: Fail step) is never taken. No job, no compute.
DEFINITION = json.dumps({
    "Version": "2020-12-01",
    "Parameters": [{"Name": "Mode", "Type": "String", "DefaultValue": "pass"}],
    "Steps": [{"Name": "Check", "Type": "Condition", "Arguments": {
        "Conditions": [{"Type": "Equals", "LeftValue": {"Get": "Parameters.Mode"},
                        "RightValue": "halt"}],
        "IfSteps": [{"Name": "Halt", "Type": "Fail", "Arguments": {"ErrorMessage": "halted"}}],
        "ElseSteps": []}}],
}, sort_keys=True)


def _settle(ctx, sm, execution):
    """A teardown that stops the execution if it still runs and waits until it has ended."""

    def status():
        return sm.describe_pipeline_execution(PipelineExecutionArn=execution)[
            "PipelineExecutionStatus"]

    def run_undo() -> None:
        if status() == "Executing":
            try:
                sm.stop_pipeline_execution(
                    PipelineExecutionArn=execution,
                    ClientRequestToken=_token("stop-" + execution.split("/")[-1]))
            except ClientError:
                # A stop refused because it ended between the read and the stop is done.
                if status() == "Executing":
                    raise
        _poll(ctx, status, lambda s: s not in ("Executing", "Stopping"), 120,
              f"execution {execution} to end")

    return run_undo


def _service(ctx):
    """A pipeline of one Condition step, whose role has no permissions."""
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-ebsm-")
    role_arn = _role(ctx, name, "sagemaker.amazonaws.com")
    ctx.on_cleanup(_gone(lambda: sm.delete_pipeline(PipelineName=name, ClientRequestToken=_token(name + "-delete")),
                         "ResourceNotFound"))
    arn = sm.create_pipeline(
        PipelineName=name, PipelineDefinition=DEFINITION, RoleArn=role_arn,
        ClientRequestToken=_token(name), Tags=[_TAG],
    )["PipelineArn"]
    return {"name": name, "arn": arn, "runs": {}}


def _pattern(svc):
    return {"source": [SOURCE], "detail-type": [DETAIL_TYPE],
            "detail": {"pipelineArn": [svc["arn"]]}}


def _trigger(ctx, svc, attempt):
    sm = ctx.client("sagemaker")
    display = f"{svc['name']}-{attempt}"
    execution = sm.start_pipeline_execution(
        PipelineName=svc["name"], PipelineExecutionDisplayName=display,
        PipelineExecutionDescription=DESCRIPTION, ClientRequestToken=_token(display),
    )["PipelineExecutionArn"]
    svc["runs"][execution] = display
    ctx.on_cleanup(_settle(ctx, sm, execution))


def _mine(svc, event):
    d = event.get("detail", {})
    return (d.get("pipelineExecutionArn") in svc["runs"]
            and d.get("currentPipelineExecutionStatus") == "Succeeded")


def _resources(ctx, svc):
    return None


def _assert_detail(ctx, svc, event):
    d = event["detail"]
    execution = d.get("pipelineExecutionArn")
    assert execution in svc["runs"], f"pipelineExecutionArn was {execution!r}"
    assert event.get("resources") == [svc["arn"], execution], (
        f"resources were {event.get('resources')!r}"
    )
    keys = ("pipelineArn", "pipelineExecutionArn", "pipelineExecutionDisplayName",
            "pipelineExecutionDescription", "currentPipelineExecutionStatus",
            "previousPipelineExecutionStatus")
    got = {k: d.get(k) for k in keys}
    want = {"pipelineArn": svc["arn"], "pipelineExecutionArn": execution,
            "pipelineExecutionDisplayName": svc["runs"][execution],
            "pipelineExecutionDescription": DESCRIPTION,
            "currentPipelineExecutionStatus": "Succeeded",
            "previousPipelineExecutionStatus": "Executing"}
    assert got == want, f"detail fields were {got!r}, expected {want!r}"
    for field in ("executionStartTime", "executionEndTime"):
        assert isinstance(d.get(field), str) and d[field], f"{field} was {d.get(field)!r}"


_TAG = {"Key": "sim2real", "Value": CHECK}
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _budget(ctx, want_s):
    """``want_s``, cut to end before the runner stops this check: a quarter of what is left, at
    most 45 s, stays for the assertions and teardown."""
    left = ctx.time_left()
    if left is None:
        return want_s
    return max(0.0, min(want_s, left - min(45.0, 0.25 * left)))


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
    """(url, arn) of a new standard queue; its teardown is registered before it exists."""
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=sqs.get_queue_url(QueueName=name)[
        "QueueUrl"]), *_QUEUE_GONE))
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    return url, arn


def _queue_policy(sqs, url, statement):
    """Set the queue's policy to one statement; it goes with the queue."""
    policy = {"Version": "2012-10-17", "Statement": [statement]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})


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
    _queue_policy(sqs, url, _events_may_send(arn, rule_arn))
    ctx.on_cleanup(_gone(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    got = events.put_rule(Name=rule, EventPattern=json.dumps(_pattern(svc)), Tags=[_TAG])["RuleArn"]
    assert got == rule_arn, f"PutRule returned {got!r}, expected {rule_arn!r}"
    ctx.on_cleanup(
        _gone(lambda: events.remove_targets(Rule=rule, Ids=["queue"]), "ResourceNotFoundException")
    )
    put = events.put_targets(Rule=rule, Targets=[{"Id": "queue", "Arn": arn}])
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


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:e2e", "concern:eventing", "dp:api", "edge:sagemaker>events:deliver", "plane:data")
def run(ctx) -> None:
    """A run of a pipeline whose one Condition step runs no job puts a SageMaker Model Building
    Pipeline Execution Status Change event (Succeeded after Executing) on the default bus; the
    rule's queue receives it with the pipeline and execution ARNs, display name and description.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/automating-sagemaker-with-eventbridge.html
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
