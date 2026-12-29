"""create-http-namespace-call-reaches-the-rule-queue-as-a-cloudtrail-api-call-event."""

from __future__ import annotations

import contextlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-http-namespace-call-reaches-the-rule-queue-as-a-cloudtrail-api-call-event"
GROUP = "cloudtrail-default-bus-delivery"
SERVICES = ["cloudtrail", "events", "servicediscovery"]
#: The beats, in order; a failure names the one it stopped in.
PHASES = ("wire", "trigger", "far_end")


def _find(pages, items, key, name, ident):
    """``ident`` of the listed item whose ``key`` is ``name``, or None; ``pages(token)`` lists."""
    token = None
    while True:
        page = pages(token)
        for item in page.get(items) or ():
            if item.get(key) == name:
                return item[ident]
        token = page.get("NextToken") or page.get("nextToken")
        if not token:
            return None


def _name(svc, attempt):
    return f"{svc['base']}-{attempt}"

SOURCE = "aws.servicediscovery"
EVENT_SOURCE = "servicediscovery.amazonaws.com"
EVENT_NAME = "CreateHttpNamespace"
TOKEN_FIELD = "name"


def _service(ctx):
    return {"base": ctx.unique_name("sim2real-ebct-sd-"), "names": [], "ops": {}}


def _create(ctx, svc, name):
    sd = ctx.client("servicediscovery")

    def run_undo() -> None:
        # The namespace exists once its create operation succeeds; delete it by the id it names.
        op = svc["ops"].get(name)
        if op is None:
            # The create may have failed after AWS took it: find the namespace by its name.
            nid = _find(lambda t: sd.list_namespaces(
                Filters=[{"Name": "NAME", "Values": [name], "Condition": "EQ"}],
                **({"NextToken": t} if t else {})), "Namespaces", "Name", name, "Id")
            if nid is not None:
                _delete(nid)
            return
        done = _poll(
            ctx,
            lambda: sd.get_operation(OperationId=op)["Operation"],
            lambda o: o["Status"] in ("SUCCESS", "FAIL"),
            120,
            f"namespace {name} create operation to finish",
            interval_s=3.0,
        )
        if done["Status"] == "SUCCESS":
            _delete(done["Targets"]["NAMESPACE"])

    def _delete(nid) -> None:
        # DeleteNamespace is an operation too: wait until the namespace is gone.
        try:
            op = sd.delete_namespace(Id=nid)["OperationId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NamespaceNotFound":
                return
            raise
        _poll(ctx, lambda: sd.get_operation(OperationId=op)["Operation"]["Status"],
              lambda st: st in ("SUCCESS", "FAIL"), 120, f"namespace {name} delete", interval_s=3.0)

    ctx.on_cleanup(run_undo)
    svc["ops"][name] = sd.create_http_namespace(
        Name=name, Description=CHECK, Tags=[_TAG]
    )["OperationId"]


def _assert_request(ctx, svc, d, params, name):
    assert params.get("description") == CHECK, (
        f"requestParameters.description was {params.get('description')!r}"
    )
    # Cloud Map records the operation id it returned.
    got = d.get("responseElements")
    assert got == {"operationId": svc["ops"][name]}, f"responseElements was {got!r}"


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


def _deliver(ctx, svc, url):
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
                print(f"  [event] {json.dumps(_printable(ctx, event), sort_keys=True)}", flush=True)  # noqa: T201
                print(f"  [attributes] {json.dumps(attrs, sort_keys=True)}", flush=True)  # noqa: T201
                return event, attrs, latency
            if time.monotonic() > deadline:
                break
            time.sleep(1)
    got = sorted({(e.get("source"), e.get("detail-type")) for e, _ in seen.values()})
    last = json.dumps([_printable(ctx, e)["detail"] for e, _ in seen.values()][-1:])[:400]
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


DETAIL_TYPE = "AWS API Call via CloudTrail"
#: CloudTrail hands a management event to EventBridge within seconds to minutes ("best effort"),
#: and a rule just put may miss the first events. A new create under a new name every POLL_S
#: covers a slow or lost delivery; each attempt's resource has its own teardown.
ATTEMPTS = 5
POLL_S = 45
#: ``userIdentity.type`` for the caller's STS ARN, by its resource kind.
IDENTITY_TYPE = {"user": "IAMUser", "assumed-role": "AssumedRole", "root": "Root"}
#: The record members that may be printed; the principal, network, client and request-id
#: members are not.
_PRINTED = (
    "awsRegion", "eventCategory", "eventName", "eventSource", "eventType", "eventVersion",
    "managementEvent", "readOnly", "requestParameters", "responseElements",
)


def _printable(ctx, event):
    """The envelope and the allowed record members, with the account id masked."""
    detail = {k: v for k, v in (event.get("detail") or {}).items() if k in _PRINTED}
    out = {k: event.get(k) for k in ("source", "detail-type", "version", "region", "resources")}
    text = json.dumps({**out, "detail": detail}).replace(ctx.account, "<account>")
    return json.loads(text)


def _pattern(svc):
    """This run's write only: its event source and name, and its own name prefix in the request."""
    return {
        "source": [SOURCE],
        "detail-type": [DETAIL_TYPE],
        "detail": {
            "eventSource": [EVENT_SOURCE],
            "eventName": [EVENT_NAME],
            "requestParameters": {TOKEN_FIELD: [{"prefix": svc["base"]}]},
        },
    }


def _trigger(ctx, svc, attempt):
    name = _name(svc, attempt)
    svc["names"].append(name)
    _create(ctx, svc, name)


def _mine(svc, event):
    """The rule matches the name prefix; this keeps only names this run created."""
    params = (event.get("detail") or {}).get("requestParameters") or {}
    return params.get(TOKEN_FIELD) in svc["names"]


def _resources(ctx, svc):
    return []


def _assert_detail(ctx, svc, event):
    """The CloudTrail record's documented members, for this run's successful write."""
    d = event["detail"]
    # eventSource and eventName repeat the rule's pattern: they check EventBridge's filtering.
    for key, want in (
        ("eventSource", EVENT_SOURCE),
        ("eventName", EVENT_NAME),
        ("awsRegion", ctx.region),
        ("recipientAccountId", ctx.account),
        ("eventType", "AwsApiCall"),
        ("eventCategory", "Management"),
        ("managementEvent", True),
        ("readOnly", False),
    ):
        assert d.get(key) == want, f"detail.{key} was {d.get(key)!r}, expected {want!r}"
    assert re.fullmatch(r"\d+\.\d+", str(d.get("eventVersion"))), (
        f"detail.eventVersion was {d.get('eventVersion')!r}"
    )
    for key in ("eventID", "eventTime"):
        assert isinstance(d.get(key), str) and d[key], f"detail.{key} was {d.get(key)!r}"
    assert d["eventTime"].endswith("Z"), f"detail.eventTime was {d['eventTime']!r}"
    assert "errorCode" not in d and "errorMessage" not in d, (
        f"the write was recorded as failed: {d.get('errorCode')!r} {d.get('errorMessage')!r}"
    )
    who = d.get("userIdentity") or {}
    caller = ctx.client("sts").get_caller_identity()["Arn"].split(":", 5)[5]
    kind = IDENTITY_TYPE.get(caller.split("/", 1)[0])
    assert kind is not None, f"the caller is a {caller.split('/', 1)[0]!r}, which this check does not map"
    assert who.get("type") == kind, f"detail.userIdentity.type was {who.get('type')!r}, expected {kind!r}"
    assert who.get("accountId") == ctx.account, "detail.userIdentity.accountId was not the caller's"
    assert isinstance(d.get("sourceIPAddress"), str) and d["sourceIPAddress"], (
        "detail.sourceIPAddress was empty"
    )
    params = d.get("requestParameters") or {}
    name = params.get(TOKEN_FIELD)
    # The same predicate as ``_mine``: it names the record's resource for ``_assert_request``.
    assert name in svc["names"], (
        f"detail.requestParameters.{TOKEN_FIELD} was {name!r}, expected one of {svc['names']!r}"
    )
    _assert_request(ctx, svc, d, params, name)


@tags("axis:happy-path", "cap:c7", "concern:e2e", "concern:eventing", "dp:api", "edge:cloudtrail>events:deliver", "edge:servicediscovery>cloudtrail:deliver", "plane:data", "requires:cloudtrail-trail")
def run(ctx) -> None:
    """A Cloud Map CreateHttpNamespace call (an API-only namespace, no DNS), recorded by the
    account's trail, reaches a default-bus rule that matches its event source, event name and
    this run's namespace name, as an AWS API Call via CloudTrail event naming it.

    Reference: https://docs.aws.amazon.com/cloud-map/latest/dg/logging-using-cloudtrail.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail.html
    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html
    """
    j = _Journal(PHASES)
    try:
        with j.phase("wire"):
            svc = _service(ctx)
            wire = _wire(ctx, svc)
        with j.phase("trigger"):
            event, _, _ = _deliver(ctx, svc, wire["url"])
        with j.phase("far_end"):
            _assert_envelope(ctx, svc, event)
            _assert_detail(ctx, svc, event)
    finally:
        j.dump()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
