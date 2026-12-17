"""event-state-tracks-terminal-status-and-a-cancelled-batch-reports-failed."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-state-tracks-terminal-status-and-a-cancelled-batch-reports-failed"
GROUP = "event-delivery"
SERVICES = ["events", "redshift-data"]

_SOURCE = "aws.redshift-data"
_DETAIL_TYPE = "Redshift Data Statement Status Change"
_DB = "stateevt"
_OWNER = "stateowner"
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
    qname = ctx.unique_name("sim2real-xsvc-rsdst-q-")
    url = sqs.create_queue(QueueName=qname, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=url))
    qarn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    rule = ctx.unique_name("sim2real-xsvc-rsdst-r-")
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


def _refused(fn):
    """(code, message) of the refusal fn() raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return _code(exc), exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _minted(sid) -> str:
    """A statement id as the API returns it: a lowercase UUID."""
    assert isinstance(sid, str) and _UUID.fullmatch(sid), f"statement id has an unexpected shape {sid!r}"
    return sid


def _sql(ctx, rsd, wg: str, sql: str, name: str) -> dict:
    """Run one setup statement to FINISHED."""
    sid = _minted(
        rsd.execute_statement(WorkgroupName=wg, Database=_DB, Sql=sql, StatementName=name)["Id"]
    )
    done = _settled(ctx, rsd, sid)
    assert done["Status"] == "FINISHED", f"{sql!r} ended {done['Status']!r}: {done.get('Error')!r}"
    return done


def _settled(ctx, rsd, sid: str) -> dict:
    return _wait_for(
        ctx,
        lambda: rsd.describe_statement(Id=sid),
        lambda d: d["Status"] in _DONE,
        f"statement {sid} to settle",
        _SQL_WAIT_S,
    )


@tags(
    "axis:happy-path",
    "cap:c3",
    "cap:c4",
    "concern:data-plane",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A WithEvent status event's state is FINISHED for a clean batch, FAILED for a failing one and
    ABORTED for a cancelled statement, while a cancelled batch, though described ABORTED, reports
    FAILED.

    Reference: https://docs.aws.amazon.com/redshift/latest/mgmt/data-api-monitoring-events.html
    """
    rsd = ctx.client("redshift-data")
    sqs = ctx.client("sqs")
    prefix = ctx.unique_name("sim2real-sevt-")
    url = _event_queue(ctx, prefix)
    wg, _ = _new_workgroup(ctx, "sevt")

    table = ctx.unique_name("sim2real_sevt_").replace("-", "_").lower()
    missing = f"{table}_never"
    # Setup statements carry the rule's name prefix too, so their silence is graded as well.
    _sql(ctx, rsd, wg, f"create table {table} (n int)", f"{prefix}-setup-0")
    _sql(ctx, rsd, wg, f"insert into {table} values " + ",".join(f"({i})" for i in range(16)),
         f"{prefix}-setup-1")
    for step in range(5):
        _sql(ctx, rsd, wg, f"insert into {table} select n + 16 from {table}",
             f"{prefix}-setup-{step + 2}")
    counted = _sql(ctx, rsd, wg, f"select count(*) from {table}", f"{prefix}-setup-count")
    rows = rsd.get_statement_result(Id=counted["Id"])["Records"]
    assert rows == [[{"longValue": 512}]], f"five doublings of 16 rows read back {rows!r}"

    clean = _minted(rsd.batch_execute_statement(
        WorkgroupName=wg, Database=_DB, WithEvent=True, StatementName=f"{prefix}-clean",
        Sqls=[f"select max(n) from {table}", f"select min(n) from {table}"],
    )["Id"])
    broken = _minted(rsd.batch_execute_statement(
        WorkgroupName=wg, Database=_DB, WithEvent=True, StatementName=f"{prefix}-broken",
        Sqls=[f"select max(n) from {table}", f"select n from {missing}"],
    )["Id"])
    clean_done = _settled(ctx, rsd, clean)
    broken_done = _settled(ctx, rsd, broken)
    assert clean_done["Status"] == "FINISHED", (
        f"the clean batch ended {clean_done['Status']!r}: {clean_done.get('Error')!r}"
    )
    assert broken_done["Status"] == "FAILED", (
        f"a batch whose second SQL reads a table that does not exist must fail, "
        f"got {broken_done['Status']!r}"
    )

    joined = ", ".join(f"{table} t{i}" for i in range(5))
    slow = _minted(rsd.batch_execute_statement(
        WorkgroupName=wg, Database=_DB, WithEvent=True, StatementName=f"{prefix}-slow",
        Sqls=[f"select count(*) from {joined}"],
    )["Id"])
    running = _wait_for(
        ctx,
        lambda: rsd.describe_statement(Id=slow)["Status"],
        lambda s: s == "STARTED" or s in _DONE,
        f"the 512^5-row batch {slow} to start",
        _SQL_WAIT_S,
        step_s=0.5,
    )
    assert running == "STARTED", f"the cross-join batch must still run when cancelled: {running!r}"
    assert rsd.cancel_statement(Id=slow)["Status"] is True, "CancelStatement did not answer true"
    slow_done = _settled(ctx, rsd, slow)
    assert slow_done["Status"] == "ABORTED", (
        f"a cancelled batch must end ABORTED, got {slow_done['Status']!r}"
    )
    # The cancel is refused once the batch is terminal, so the event cannot be for a later state.
    assert _refused(lambda: rsd.cancel_statement(Id=slow)) == (
        "ValidationException",
        f"Could not cancel a query that is already in ABORTED state with ID: {slow}",
    ), "a second cancel of the aborted batch was not refused as expected"

    lone = _minted(rsd.execute_statement(
        WorkgroupName=wg, Database=_DB, WithEvent=True, StatementName=f"{prefix}-lone",
        Sql=f"select count(*) from {joined}",
    )["Id"])
    lone_running = _wait_for(
        ctx,
        lambda: rsd.describe_statement(Id=lone)["Status"],
        lambda s: s == "STARTED" or s in _DONE,
        f"the 512^5-row statement {lone} to start",
        _SQL_WAIT_S,
        step_s=0.5,
    )
    assert lone_running == "STARTED", f"the cross-join statement must still run: {lone_running!r}"
    assert rsd.cancel_statement(Id=lone)["Status"] is True, "CancelStatement did not answer true"
    lone_done = _settled(ctx, rsd, lone)
    assert lone_done["Status"] == "ABORTED", f"cancelled statement ended {lone_done['Status']!r}"

    # DescribeStatement says ABORTED for both cancels; only the batch's event says FAILED.
    want = {clean: "FINISHED", broken: "FAILED", slow: "FAILED", lone: "ABORTED"}
    got: dict = {}
    for sid in want:
        _gather(ctx, sqs, url, got, sid)
    # A last WithEvent statement under the same prefix is the barrier: its event arrives after
    # anything the setup statements or the four graded ones would still publish.
    barrier = _minted(rsd.execute_statement(
        WorkgroupName=wg, Database=_DB, WithEvent=True, StatementName=f"{prefix}-barrier",
        Sql="select 1",
    )["Id"])
    barrier_done = _settled(ctx, rsd, barrier)
    assert barrier_done["Status"] == "FINISHED", f"the barrier ended {barrier_done['Status']!r}"
    _gather(ctx, sqs, url, got, barrier)
    states = {sid: sorted({e.get("detail", {}).get("state") for e in got[sid]}) for sid in want}
    assert states == {sid: [state] for sid, state in want.items()}, (
        f"event states per batch were {states!r}; expected {want!r}"
    )
    for sid, name in ((clean, "clean"), (broken, "broken"), (slow, "slow"), (lone, "lone")):
        detail = got[sid][0].get("detail", {})
        assert detail.get("statementName") == f"{prefix}-{name}", (
            f"the {name} batch's event carried statementName {detail.get('statementName')!r}"
        )
    assert set(got) == set(want) | {barrier}, (
        f"events arrived for {sorted(got)!r}; only the five WithEvent statements publish"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
