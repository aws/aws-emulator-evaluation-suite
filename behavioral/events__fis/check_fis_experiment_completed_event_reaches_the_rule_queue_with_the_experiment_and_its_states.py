"""fis-experiment-completed-event-reaches-the-rule-queue-with-the-experiment-and-its-states."""

from __future__ import annotations

import contextlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fis-experiment-completed-event-reaches-the-rule-queue-with-the-experiment-and-its-states"
GROUP = "fis-default-bus-delivery"
SERVICES = ["events", "fis"]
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

SOURCE = "aws.fis"
DETAIL_TYPE = "FIS Experiment State Change"
#: An experiment completes about 70 s after StartExperiment, usually after a new rule is in
#: effect; a second experiment from the same template covers a rule that was not.
ATTEMPTS = 2
POLL_S = 110
#: The only action: wait one minute. It has no targets, so the experiment touches no resource.
ACTIONS = {"wait": {"actionId": "aws:fis:wait", "parameters": {"duration": "PT1M"}}}


def _settle(ctx, fis, experiment):
    """A teardown that stops the experiment if it still runs and waits until it has ended."""

    def run_undo() -> None:
        state = fis.get_experiment(id=experiment)["experiment"]["state"]["status"]
        if state in ("pending", "initiating", "running"):
            try:
                fis.stop_experiment(id=experiment)
            except ClientError as exc:
                # GetExperiment can read running after the experiment ended; FIS then refuses the
                # stop naming the final state, which is done. Any other refusal is not.
                err = exc.response["Error"]
                if err["Code"] != "ValidationException" or "in final state" not in err["Message"]:
                    raise
                return
        _poll(
            ctx,
            lambda: fis.get_experiment(id=experiment)["experiment"]["state"]["status"],
            lambda s: s in ("completed", "stopped", "failed", "cancelled"),
            180,
            f"experiment {experiment} to end",
        )

    return run_undo


def _service(ctx):
    """An experiment template that only waits, run by a role with no permissions."""
    fis = ctx.client("fis")
    name = ctx.unique_name("sim2real-ebfis-")
    role_arn = _role(ctx, name, "fis.amazonaws.com")
    made = {}
    ctx.on_cleanup(_gone(lambda: made and fis.delete_experiment_template(id=made["id"]),
                         "ResourceNotFoundException"))
    made["id"] = fis.create_experiment_template(
        clientToken=name,
        description=f"{name}: wait only, no targets",
        stopConditions=[{"source": "none"}],
        targets={},
        actions=ACTIONS,
        roleArn=role_arn,
        tags={"sim2real": CHECK},
    )["experimentTemplate"]["id"]
    return {"name": name, "template": made["id"], "experiments": []}


def _pattern(svc):
    return {"source": [SOURCE], "detail-type": [DETAIL_TYPE],
            "detail": {"experiment-template-id": [svc["template"]]}}


def _trigger(ctx, svc, attempt):
    fis = ctx.client("fis")
    made = {}

    def start():
        try:
            made["id"] = fis.start_experiment(
                clientToken=f"{svc['name']}-{attempt}", experimentTemplateId=svc["template"],
                tags={"sim2real": CHECK},
            )["experiment"]["id"]
            return True
        except ClientError as exc:
            # A new role's trust is not yet visible to FIS: retry within the budget.
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "Unable to assume role" not in err["Message"]:
                raise
            return False

    # The wait cleanup is registered once the id exists; a failed start leaves nothing to wait on.
    _poll(ctx, start, bool, 60, "FIS to accept the experiment's new role", interval_s=5.0)
    experiment = made["id"]
    svc["experiments"].append(experiment)
    ctx.on_cleanup(_settle(ctx, fis, experiment))


def _mine(svc, event):
    d = event.get("detail", {})
    return (d.get("experiment-id") in svc["experiments"]
            and (d.get("new-state") or {}).get("status") == "completed")


def _resources(ctx, svc):
    return None


def _assert_detail(ctx, svc, event):
    d = event["detail"]
    experiment = d.get("experiment-id")
    assert experiment in svc["experiments"], (
        f"experiment-id was {experiment!r}, expected one of {svc['experiments']!r}"
    )
    arn = f"arn:{svc['partition']}:fis:{ctx.region}:{ctx.account}:experiment/{experiment}"
    assert event.get("resources") == [arn], f"resources were {event.get('resources')!r}"
    assert d.get("experiment-template-id") == svc["template"], (
        f"experiment-template-id was {d.get('experiment-template-id')!r}"
    )
    new, old = d.get("new-state") or {}, d.get("old-state") or {}
    assert (new.get("status"), old.get("status")) == ("completed", "running"), (
        f"new-state/old-state were {new!r}/{old!r}, expected completed after running"
    )
    for state in (new, old):
        assert isinstance(state.get("reason"), str), f"a state carries no reason: {state!r}"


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


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:e2e", "concern:eventing", "dp:api", "edge:fis>events:deliver", "plane:data", "resource:account-singleton:fis-active-experiment-quota")
def run(ctx) -> None:
    """An experiment whose only action is aws:fis:wait for one minute, with no targets, puts an FIS
    Experiment State Change event with new-state completed (old-state running) on the default
    bus; the rule's queue receives it with the experiment and template ids.

    Reference: https://docs.aws.amazon.com/fis/latest/userguide/monitoring-eventbridge.html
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
