"""batch-with-event-publishes-its-status-event-and-a-batch-without-publishes-none."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-with-event-publishes-its-status-event-and-a-batch-without-publishes-none"
GROUP = "event-delivery"
SERVICES = ["events", "redshift-data"]

_SOURCE = "aws.redshift-data"
_DETAIL_TYPE = "Redshift Data Statement Status Change"
_DB = "batchevt"
_OWNER = "batchowner"
_RPU = 8
_WORKGROUP_WAIT_S = 900.0
_SQL_WAIT_S = 300.0
_EVENT_WAIT_S = 300.0
_DONE = {"FINISHED", "FAILED", "ABORTED"}
_UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _cap(ctx, want_s: float) -> float:
    """want_s, shortened to what the run has left so a wait fails with its own message."""
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 30.0))


def _wait_for(ctx, read, ok, what: str, want_s: float, step_s: float = 2.0):
    """Read until ok(value) holds; raise naming the last value once the time is up."""
    limit = time.monotonic() + _cap(ctx, want_s)
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > limit:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(step_s)


def _drop_workgroup(rss, name: str) -> None:
    """Delete the workgroup and wait until it is gone, so its namespace can follow."""
    for attempt in range(10):
        try:
            rss.delete_workgroup(workgroupName=name)
            break
        except ClientError as exc:
            if _code(exc) == "ResourceNotFoundException":
                return
            if _code(exc) != "ConflictException" or attempt == 9:
                raise
            time.sleep(min(30.0, 3.0 * (attempt + 1)))
    limit = time.monotonic() + 600.0
    while True:
        try:
            rss.get_workgroup(workgroupName=name)
        except ClientError as exc:
            if _code(exc) == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > limit:
            raise AssertionError(f"workgroup {name} still present after its delete")
        time.sleep(2.0)


def _drop_namespace(rss, name: str) -> None:
    for attempt in range(10):
        try:
            rss.delete_namespace(namespaceName=name)
            return
        except ClientError as exc:
            if _code(exc) == "ResourceNotFoundException":
                return
            if _code(exc) != "ConflictException" or attempt == 9:
                raise
            time.sleep(min(30.0, 3.0 * (attempt + 1)))


def _new_workgroup(ctx, label: str):
    """A minimal serverless namespace and workgroup in the run's network; (name, workgroup)."""
    rss = ctx.client("redshift-serverless")
    ns = ctx.unique_name(f"sim2real-xsvc-{label}-ns-").lower()
    wg = ctx.unique_name(f"sim2real-xsvc-{label}-wg-").lower()
    rss.create_namespace(
        namespaceName=ns,
        adminUsername=_OWNER,
        adminUserPassword="Zq9" + ctx.unique_name("p").replace("-", ""),
        dbName=_DB,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_namespace(rss, ns))
    rss.create_workgroup(
        workgroupName=wg,
        namespaceName=ns,
        baseCapacity=_RPU,
        publiclyAccessible=False,
        subnetIds=ctx.network().subnet_ids,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_workgroup(rss, wg))
    group = _wait_for(
        ctx,
        lambda: rss.get_workgroup(workgroupName=wg)["workgroup"],
        lambda g: g["status"] == "AVAILABLE",
        f"workgroup {wg} to become AVAILABLE",
        _WORKGROUP_WAIT_S,
    )
    return wg, group


def _event_queue(ctx, name_prefix: str):
    """A queue fed by a rule matching Data API status events whose statementName has the prefix."""
    sqs = ctx.client("sqs")
    events = ctx.client("events")
    qname = ctx.unique_name("sim2real-xsvc-rsdevt-q-")
    url = sqs.create_queue(QueueName=qname, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=url))
    qarn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    rule = ctx.unique_name("sim2real-xsvc-rsdevt-r-")
    pattern = {
        "source": [_SOURCE],
        "detail-type": [_DETAIL_TYPE],
        "detail": {"statementName": [{"prefix": name_prefix}]},
    }
    rarn = events.put_rule(
        Name=rule,
        EventPattern=json.dumps(pattern),
        State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(lambda: events.delete_rule(Name=rule))
    sqs.set_queue_attributes(
        QueueUrl=url,
        Attributes={
            "Policy": json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": {"Service": "events.amazonaws.com"},
                    "Action": "sqs:SendMessage",
                    "Resource": qarn,
                    "Condition": {"ArnEquals": {"aws:SourceArn": rarn}},
                }],
            })
        },
    )
    events.put_targets(Rule=rule, Targets=[{"Id": "q", "Arn": qarn}])
    ctx.on_cleanup(lambda: events.remove_targets(Rule=rule, Ids=["q"]))
    return url


def _gather(ctx, sqs, url: str, got: dict, want: str) -> dict:
    """Receive until an event for statement `want` is in got; got maps statementId to envelopes."""
    limit = time.monotonic() + _cap(ctx, _EVENT_WAIT_S)
    while want not in got:
        if time.monotonic() > limit:
            raise AssertionError(
                f"no status event for statement {want!r} arrived; events seen for {sorted(got)!r}"
            )
        batch = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
        for msg in batch.get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            envelope = json.loads(msg["Body"])
            sid = envelope.get("detail", {}).get("statementId")
            got.setdefault(sid, []).append(envelope)
    return got


def _drain(ctx, sqs, url: str, got: dict, hold_s: float) -> dict:
    """Keep receiving for hold_s more seconds so a late or duplicate event still lands in got."""
    limit = time.monotonic() + _cap(ctx, hold_s)
    while time.monotonic() < limit:
        batch = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
        for msg in batch.get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            envelope = json.loads(msg["Body"])
            got.setdefault(envelope.get("detail", {}).get("statementId"), []).append(envelope)
    return got


def _batch(rsd, **kwargs) -> str:
    """Start a batch and return its id, which the API mints as a lowercase UUID."""
    sid = rsd.batch_execute_statement(**kwargs)["Id"]
    assert isinstance(sid, str) and _UUID.fullmatch(sid), f"batch id has an unexpected shape {sid!r}"
    return sid


def _settled(ctx, rsd, sid: str) -> dict:
    return _wait_for(
        ctx,
        lambda: rsd.describe_statement(Id=sid),
        lambda d: d["Status"] in _DONE,
        f"statement {sid} to settle",
        _SQL_WAIT_S,
    )


@tags(
    "axis:negative-delivery",
    "cap:c3",
    "concern:data-plane",
    "concern:eventing",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A BatchExecuteStatement with WithEvent=true publishes one status-change event for the batch
    id, not its sub-statements, while the same batch without WithEvent publishes nothing.

    Reference: https://docs.aws.amazon.com/redshift/latest/mgmt/data-api-monitoring-events.html
    """
    rsd = ctx.client("redshift-data")
    sqs = ctx.client("sqs")
    prefix = ctx.unique_name("sim2real-bevt-")
    # The wiring exists before any statement, and workgroup provisioning covers rule propagation.
    url = _event_queue(ctx, prefix)
    wg, group = _new_workgroup(ctx, "bevt")
    partition = group["workgroupArn"].split(":")[1]
    # The event names a serverless workgroup in the provisioned-cluster ARN form, by workgroup id.
    backing = (
        f"arn:{partition}:redshift:{ctx.region}:{ctx.account}:cluster:"
        f"serverless-{ctx.account}-{group['workgroupId']}"
    )

    sqls = ["select 7 as seven", "select 'x' as letter"]
    loud_name, quiet_name, again_name = f"{prefix}-on", f"{prefix}-off", f"{prefix}-again"
    loud = _batch(
        rsd, WorkgroupName=wg, Database=_DB, Sqls=sqls, WithEvent=True, StatementName=loud_name
    )
    quiet = _batch(rsd, WorkgroupName=wg, Database=_DB, Sqls=sqls, StatementName=quiet_name)
    assert loud != quiet, f"two batches must get two ids, both got {loud!r}"

    loud_done = _settled(ctx, rsd, loud)
    quiet_done = _settled(ctx, rsd, quiet)
    for label, done in (("WithEvent", loud_done), ("default", quiet_done)):
        assert done["Status"] == "FINISHED", (
            f"the {label} batch must finish, got {done['Status']!r} error {done.get('Error')!r}"
        )
    loud_subs = sorted(s["Id"] for s in loud_done["SubStatements"])
    quiet_subs = sorted(s["Id"] for s in quiet_done["SubStatements"])
    assert loud_subs == [f"{loud}:1", f"{loud}:2"], f"sub-statement ids were {loud_subs!r}"

    settled_at = time.monotonic()
    got = _gather(ctx, sqs, url, {}, loud)
    # The WithEvent batch's own delivery latency sizes the later silence window.
    latency_s = time.monotonic() - settled_at
    envelope = got[loud][0]
    assert envelope.get("source") == _SOURCE, f"source was {envelope.get('source')!r}"
    assert envelope.get("detail-type") == _DETAIL_TYPE, (
        f"detail-type was {envelope.get('detail-type')!r}"
    )
    assert envelope.get("account") == ctx.account, f"account was {envelope.get('account')!r}"
    assert envelope.get("region") == ctx.region, f"region was {envelope.get('region')!r}"
    assert envelope.get("resources") == [backing], (
        f"resources must be [{backing!r}] for the workgroup the batch ran on; "
        f"got {envelope.get('resources')!r}"
    )
    detail = envelope.get("detail", {})
    assert detail.get("statementName") == loud_name, (
        f"detail.statementName was {detail.get('statementName')!r}, expected {loud_name!r}"
    )
    assert detail.get("state") == "FINISHED", f"detail.state was {detail.get('state')!r}"

    # A later WithEvent batch on the same wiring is the barrier for the default batch's silence.
    again = _batch(
        rsd, WorkgroupName=wg, Database=_DB, Sqls=sqls, WithEvent=True, StatementName=again_name
    )
    again_done = _settled(ctx, rsd, again)
    assert again_done["Status"] == "FINISHED", f"third batch ended {again_done['Status']!r}"
    _gather(ctx, sqs, url, got, again)
    # Hold the queue open for three times the measured latency past the barrier, so a default
    # batch event or a duplicate that arrives later than the barrier is still seen.
    _drain(ctx, sqs, url, got, max(30.0, 3.0 * latency_s))
    counts = {sid: len(got.get(sid, [])) for sid in (loud, again)}
    assert counts == {loud: 1, again: 1}, (
        f"each WithEvent batch must publish exactly one event; counts were {list(counts.values())!r}"
    )
    assert got[again][0].get("detail", {}).get("statementName") == again_name, (
        f"the third batch's event named {got[again][0].get('detail')!r}"
    )

    assert quiet not in got, (
        f"the batch sent without WithEvent published an event: {got[quiet]!r}"
    )
    stray = sorted(set(got) & set(loud_subs + quiet_subs))
    assert stray == [], f"sub-statements published events of their own: {stray!r}"
    assert set(got) == {loud, again}, (
        f"events arrived for exactly these statement ids {sorted(got)!r}; "
        f"expected only the two WithEvent batches"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
