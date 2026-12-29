"""athena-query-succeeded-event-is-written-to-the-rule-log-group."""

from __future__ import annotations

import contextlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "athena-query-succeeded-event-is-written-to-the-rule-log-group"
GROUP = "athena-eventbridge-logs-chain"
SERVICES = ["athena", "events"]
#: The beats, in order; a failure names the one it stopped in.
PHASES = ("wire", "trigger", "far_end")


_TAG = {"Key": "sim2real", "Value": CHECK}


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


def _rule(ctx, name, pattern, target):
    """A default-bus rule for ``pattern`` whose one target is ``target``; returns the rule ARN."""
    events = ctx.client("events")
    ctx.on_cleanup(_gone(lambda: events.delete_rule(Name=name), "ResourceNotFoundException"))
    arn = events.put_rule(Name=name, EventPattern=json.dumps(pattern), Tags=[_TAG])["RuleArn"]
    ctx.on_cleanup(_gone(lambda: events.remove_targets(Rule=name, Ids=[target["Id"]]),
                         "ResourceNotFoundException"))
    put = events.put_targets(Rule=name, Targets=[target])
    assert put["FailedEntryCount"] == 0, f"the target was refused: {put['FailedEntries']!r}"
    return arn


def _envelope(ctx, event):
    """The envelope every AWS service event carries, for this chain's source and detail type."""
    assert event.get("source") == SOURCE, f"source was {event.get('source')!r}"
    assert event.get("detail-type") == DETAIL_TYPE, f"detail-type was {event.get('detail-type')!r}"
    assert event.get("version") == "0", f"version was {event.get('version')!r}"
    assert event.get("account") == ctx.account, "account was not the caller's account"
    assert event.get("region") == ctx.region, f"region was {event.get('region')!r}"
    assert isinstance(event.get("id"), str) and event["id"], f"id was {event.get('id')!r}"
    assert isinstance(event.get("time"), str) and event["time"].endswith("Z"), (
        f"time was {event.get('time')!r}"
    )


SOURCE = "aws.athena"
DETAIL_TYPE = "Athena Query State Change"
#: A SELECT 1 is cheap (the 10 MB minimum) and repeatable: another covers a rule not yet in effect.
ATTEMPTS = 3
POLL_S = 60
QUERY = "SELECT 1"


def _empty_and_delete(s3, bucket):
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _delete_work_group(athena, name):
    """Delete the workgroup and its saved state; one Athena no longer knows is done."""
    try:
        athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)
    except ClientError as exc:
        err = exc.response["Error"]
        # Athena answers a workgroup that does not exist with InvalidRequestException.
        if not (err["Code"] == "InvalidRequestException" and "not found" in err["Message"]):
            raise


def _delete_scoped_policies(logs, group_arn):
    try:
        for p in logs.describe_resource_policies(
            resourceArn=group_arn, policyScope="RESOURCE"
        ).get("resourcePolicies", []):
            logs.delete_resource_policy(resourceArn=group_arn, expectedRevisionId=p["revisionId"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _settle_query(ctx, athena, query):
    """A teardown that waits until the query has ended."""

    def state():
        return athena.get_query_execution(QueryExecutionId=query)["QueryExecution"]["Status"][
            "State"]

    return lambda: _poll(ctx, state, lambda s: s not in ("QUEUED", "RUNNING"), 120,
                         f"query {query} to end")


def _chain(ctx):
    """Workgroup (results to its own bucket) -> default-bus rule -> log group admitting the rule."""
    s3 = ctx.client("s3")
    athena = ctx.client("athena")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-ebathlog-")
    ctx.on_cleanup(lambda: _empty_and_delete(s3, name))
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [_TAG]})
    ctx.on_cleanup(lambda: _delete_work_group(athena, name))
    athena.create_work_group(
        Name=name,
        Configuration={"ResultConfiguration": {"OutputLocation": f"s3://{name}/results/"},
                       "EnforceWorkGroupConfiguration": True,
                       "PublishCloudWatchMetricsEnabled": True},
        Tags=[_TAG],
    )
    group = f"/aws/events/{name}"
    ctx.on_cleanup(_gone(lambda: logs.delete_log_group(logGroupName=group),
                         "ResourceNotFoundException"))
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    group_arn = next(
        g["arn"] for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if g["logGroupName"] == group
    ).removesuffix(":*")
    partition = group_arn.split(":")[1]
    # Buckets should refuse requests that do not use TLS.
    s3.put_bucket_policy(Bucket=name, Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "TlsOnly", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
        "Resource": [f"arn:{partition}:s3:::{name}", f"arn:{partition}:s3:::{name}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}))
    rule = name + "-rule"
    rule_arn = f"arn:{partition}:events:{ctx.region}:{ctx.account}:rule/{rule}"
    # A policy scoped to this one log group (never an account-level one), for this one rule.
    ctx.on_cleanup(lambda: _delete_scoped_policies(logs, group_arn))
    logs.put_resource_policy(resourceArn=group_arn, policyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": f"{group_arn}:*",
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }))
    pattern = {"source": [SOURCE], "detail-type": [DETAIL_TYPE],
               "detail": {"workgroupName": [name], "currentState": ["SUCCEEDED"]}}
    got = _rule(ctx, rule, pattern, {"Id": "logs", "Arn": group_arn})
    assert got == rule_arn, f"PutRule returned {got!r}, expected {rule_arn!r}"
    return {"workgroup": name, "group": group, "queries": []}


def _fire(ctx, chain, attempt):
    athena = ctx.client("athena")
    query = athena.start_query_execution(QueryString=QUERY, WorkGroup=chain["workgroup"])[
        "QueryExecutionId"]
    chain["queries"].append(query)
    ctx.on_cleanup(_settle_query(ctx, athena, query))


def _seen(ctx, chain):
    """The first log record in the group that is this run's SUCCEEDED query event."""
    logs = ctx.client("logs")
    try:
        pages = list(logs.get_paginator("filter_log_events").paginate(logGroupName=chain["group"]))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return None
    for page in pages:
        for rec in page.get("events", []):
            event = json.loads(rec["message"])
            if event.get("detail", {}).get("queryExecutionId") in chain["queries"]:
                return event
    return None


def _assert_last(ctx, chain, event):
    _envelope(ctx, event)
    assert event.get("resources") == [], f"resources were {event.get('resources')!r}"
    d = event["detail"]
    query = d.get("queryExecutionId")
    assert query in chain["queries"], f"queryExecutionId was {query!r}"
    want = {"currentState": "SUCCEEDED", "previousState": "RUNNING", "queryExecutionId": query,
            "statementType": "DML", "workgroupName": chain["workgroup"]}
    got = {k: d.get(k) for k in want}
    assert got == want, f"detail fields were {got!r}, expected {want!r}"
    for field in ("sequenceNumber", "versionId"):
        assert isinstance(d.get(field), str) and d[field], f"{field} was {d.get(field)!r}"


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:e2e", "concern:eventing", "dp:api", "edge:athena>events:deliver", "edge:events>logs:deliver", "plane:data")
def run(ctx) -> None:
    """A SELECT 1's Athena Query State Change event with currentState SUCCEEDED, routed by a
    default-bus rule to a log group whose group-scoped policy admits it, is written as one log
    record naming the query, workgroup and statement type.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/athena-events.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-resource-based.html
    """
    j = _Journal(PHASES)
    try:
        with j.phase("wire"):
            chain = _chain(ctx)
        with j.phase("trigger"):
            hit = None
            for attempt in range(ATTEMPTS):
                fired = time.monotonic()
                _fire(ctx, chain, attempt)
                deadline = fired + _budget(ctx, POLL_S)
                while hit is None and time.monotonic() < deadline:
                    hit = _seen(ctx, chain)
                    if hit is None:
                        time.sleep(2)
                if hit is not None:
                    latency = time.monotonic() - fired
                    print(f"  [latency] {latency:.1f}s attempt={attempt + 1}", flush=True)  # noqa: T201
                    print(f"  [last-hop] {json.dumps(hit, sort_keys=True, default=str)}", flush=True)  # noqa: T201
                    break
            assert hit is not None, f"nothing for this run reached the last hop after {ATTEMPTS} trigger(s)"
        with j.phase("far_end"):
            _assert_last(ctx, chain, hit)
    finally:
        j.dump()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
