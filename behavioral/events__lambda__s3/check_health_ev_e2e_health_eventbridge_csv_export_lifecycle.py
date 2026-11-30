"""health-ev-e2e-health-eventbridge-csv-export-lifecycle."""

from __future__ import annotations

import contextlib
import io
import json
import time
import zipfile
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "health-ev-e2e-health-eventbridge-csv-export-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: iam and logs are exercised only as infrastructure the check depends on — the execution role the
#: estate supplies and the log group its cleanup deletes — not as what is under test;
#: cloudformation likewise, as the deploy/destroy front end.
SERVICES = ["events", "lambda", "s3"]

#: setup is omitted: the export bucket starts out empty with nothing to seed, so a setup phase would
#: assert a hook that was never there. Emptying residue happens in pre_invoke instead.
PHASES = ("deploy", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "health-export-preconditions" / "template.json"

#: A tail allowance for CloudFormation convergence, kept at or below the suite's default budget so
#: it doesn't raise the timeout for the other checks sharing this directory's suite.
_STACK_DEADLINE_S = 300.0
_DELIVERY_DEADLINE_S = 180.0


@tags("axis:happy-path", "concern:data-plane", "concern:deploy", "concern:e2e", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A fixed call sequence wires a bus-qualified rule on the deployed bus to a Lambda that exports
    one published event's detail to S3 exactly; teardown and destroy each leave what the phase
    before depended on, with the exact not-found answers for the deleted rule, function and stack."""
    trajectory = _Trajectory

    ev = ctx.client("events")
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    function_name = ctx.unique_name("sim2real-scn-hev-fn-")
    rule_name = ctx.unique_name("sim2real-scn-hev-rule-")
    log_group = f"/aws/lambda/{function_name}"
    added: dict[str, str | None] = {"bus": None}

    # Registered BEFORE the function is created, and before the rule: the log group outlives
    # delete_function and nothing else reaps it, so an unreaped group leaks silently and forever.
    # Cleanups run LIFO, so these fire rule -> function -> log group, the reverse of registration.
    ctx.on_cleanup(lambda: _reap_log_group_net(logs, log_group))
    ctx.on_cleanup(lambda: _drop_function_net(lam, function_name))
    ctx.on_cleanup(lambda: _drop_rule_net(ev, rule_name, added))

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        bus, bucket, role_name = est["bus"], est["bucket"], est["role_name"]
        added["bus"] = bus
        assert bus and bucket and role_name, f"the stack produced incomplete outputs: {est!r}"

        described_bus = ev.describe_event_bus(Name=bus)
        assert described_bus["Name"] == bus, (
            f"the deployed bus describes as {described_bus['Name']!r}"
        )
        assert described_bus["Arn"] == est["bus_arn"], (
            f"describe_event_bus reports {described_bus['Arn']!r}, the stack output was "
            f"{est['bus_arn']!r}"
        )
        assert _keys(s3, bucket) == [], (
            f"the freshly deployed export bucket already holds {_keys(s3, bucket)!r}; deploy seeds "
            f"nothing into it, which is why this replay declares no setup phase"
        )
        trust = iam.get_role(RoleName=role_name)["Role"]["AssumeRolePolicyDocument"]
        principals = [s["Principal"]["Service"] for s in trust["Statement"]]
        assert principals == ["lambda.amazonaws.com"], (
            f"the deployed execution role trusts {principals!r}, not Lambda alone"
        )

    with j.phase("pre_invoke"):
        # Wipes the export bucket back to its empty baseline. Residue is seeded FIRST, so the reset
        # has something to converge FROM — a reset run against an already-empty bucket grades nothing.
        for index in range(3):
            s3.put_object(Bucket=bucket, Key=f"health-events/stale/{index}.json",
                          Body=json.dumps({"stale": index}).encode("utf-8"))
        seeded = _keys(s3, bucket)
        assert len(seeded) == 3, f"the seeded residue is {seeded!r}, expected 3 objects"

        first = _reset_bucket(s3, bucket)
        second = _reset_bucket(s3, bucket)
        assert first == second == 0, (
            f"the reset is not idempotent or did not converge: the first pass left {first} objects, "
            f"the second left {second}, expected 0 both times"
        )
        # It must empty the bucket, never remove it: the bucket is a precondition resource.
        assert s3.head_bucket(Bucket=bucket)["ResponseMetadata"]["HTTPStatusCode"] == 200, (
            "the reset removed the export bucket itself; it must leave the precondition resources "
            "in place for the next trial"
        )

    with j.phase("solve"):
        fired, solved = _solve(ctx, trajectory, bucket=bucket, bus=bus, role_name=role_name,
                               function_name=function_name, rule_name=rule_name)
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )

        # Beyond the call sequence: the live state each call should have produced.
        config = lam.get_function(FunctionName=function_name)["Configuration"]
        assert config["Role"].endswith(f":role/{role_name}"), (
            f"the exporter runs as {config['Role']!r}, not as the estate's {role_name!r}"
        )
        described_rule = ev.describe_rule(Name=rule_name, EventBusName=bus)
        assert described_rule["State"] == "ENABLED", (
            f"the rule is {described_rule['State']!r}, not ENABLED"
        )
        pattern = json.loads(described_rule["EventPattern"])
        assert trajectory.TASK_PATTERN_SOURCE in pattern["source"], (
            f"the rule's pattern matches {pattern['source']!r}; the task requires "
            f"{trajectory.TASK_PATTERN_SOURCE!r}"
        )
        # Graded against EventBridge's own matcher: a caller cannot publish a genuine aws.health
        # event, and PutEvents refuses a synthetic one (see PROXY_SOURCE below).
        assert ev.test_event_pattern(
            EventPattern=described_rule["EventPattern"],
            Event=json.dumps(_health_envelope(trajectory)),
        )["Result"], (
            f"the rule's pattern {described_rule['EventPattern']!r} does not match a real AWS Health "
            f"envelope — the source is present as a string but the rule would never fire"
        )
        targets = ev.list_targets_by_rule(Rule=rule_name, EventBusName=bus)["Targets"]
        assert [t["Arn"] for t in targets] == [solved["function_arn"]], (
            f"the rule targets {targets!r}, the exporter is {solved['function_arn']!r}"
        )
        # The SourceArn condition must scope to the bus-qualified rule arn, not the unqualified form.
        assert solved["rule_arn"].endswith(f":rule/{bus}/{rule_name}"), (
            f"the rule arn is {solved['rule_arn']!r}; a custom-bus rule arn is qualified with the bus"
        )
        statements = json.loads(lam.get_policy(FunctionName=function_name)["Policy"])["Statement"]
        scoped = [
            s for s in statements
            if s.get("Principal") == {"Service": "events.amazonaws.com"}
            and s.get("Condition", {}).get("ArnLike", {}).get("AWS:SourceArn")
            == solved["rule_arn"]
        ]
        assert len(scoped) == 1, (
            f"the resource policy has {len(scoped)} statements scoping events.amazonaws.com to "
            f"{solved['rule_arn']!r}: {statements!r}"
        )

        # And the half no structural criterion can reach: the chain actually delivers.
        landed = _poll_keys(s3, bucket, lambda keys: len(keys) >= 1,
                            description="the published event reaching S3")
        assert len(landed) == 1, f"one published event produced {len(landed)} objects: {landed!r}"
        exported = json.loads(
            s3.get_object(Bucket=bucket, Key=landed[0])["Body"].read().decode("utf-8"))
        assert exported == trajectory.HEALTH_DETAIL, (
            f"the exported object is {exported!r}; the handler must export the envelope's detail "
            f"verbatim, which is {trajectory.HEALTH_DETAIL!r}"
        )
        # A BARRIER, not an assertion about latency. The exporter's log group is created LAZILY by the
        # first invocation that writes, and can still be absent well after that invocation returns.
        # Establishing its existence HERE is what lets the cleanup phase grade SURVIVAL, rather than
        # accidentally grading "it had not been created yet" — the propagation delay and the thing
        # under test share one observable, so the barrier is mandatory.
        _poll(
            lambda: [g["logGroupName"] for g in
                     logs.describe_log_groups(logGroupNamePrefix=log_group)["logGroups"]],
            lambda names: log_group in names,
            timeout_s=_DELIVERY_DEADLINE_S,
            description=f"the exporter's log group {log_group} appeared after its first invocation")

    with j.phase("post_invoke"):
        # Removes the targets, deletes the rule and function, and wipes the bucket back to empty,
        # with the GRADED calls here on the happy path: the verdict is fixed before ctx.on_cleanup
        # runs, so a defect only the cleanup net would catch can never fail the check.
        assert _drop_rule(ev, rule_name, bus) == 0, (
            f"post_invoke did not remove the rule {rule_name!r} that solve created"
        )
        assert _drop_function(lam, function_name) == 0, (
            f"post_invoke did not remove the function {function_name!r} that solve created"
        )
        assert _reset_bucket(s3, bucket) == 0, (
            "post_invoke did not wipe the objects the exporter wrote"
        )

        code, message = _absent_code(lambda: ev.describe_rule(Name=rule_name, EventBusName=bus))
        assert code == "ResourceNotFoundException", (
            f"the rule still describes after post_invoke (got {code!r}) — the restore is not "
            f"observable"
        )
        assert message == f"Rule {rule_name} does not exist on EventBus {bus}.", (
            f"describe_rule on the deleted rule {rule_name!r} returned message {message!r}"
        )
        code, message = _absent_code(lambda: lam.get_function(FunctionName=function_name))
        assert code == "ResourceNotFoundException", (
            f"the function still describes after post_invoke (got {code!r})"
        )
        assert message == (
            f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:"
            f"{function_name}"
        ), f"get_function on the deleted function {function_name!r} returned message {message!r}"
        assert _keys(s3, bucket) == [], (
            f"the export bucket still holds {_keys(s3, bucket)!r} after post_invoke"
        )
        # post_invoke must not reach the estate's own resources: deploy's bus, bucket and role all
        # survive it.
        assert ev.describe_event_bus(Name=bus)["Name"] == bus, (
            "post_invoke deleted the custom bus; it must keep it as a precondition resource"
        )
        assert iam.get_role(RoleName=role_name)["Role"]["RoleName"] == role_name, (
            "post_invoke deleted the execution role; it must keep it"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING: `delete_function` does NOT remove `/aws/lambda/<fn>`, and no earlier phase
        # reaps the exporter's log group, so this phase is the only chance to reclaim it.
        surviving = logs.describe_log_groups(logGroupNamePrefix=log_group)["logGroups"]
        assert [g["logGroupName"] for g in surviving] == [log_group], (
            f"the exporter's log group did not survive post_invoke: {surviving!r}. delete_function "
            f"leaves it behind, and that survival is the residue this phase exists to reap"
        )
        assert _reap_log_group(logs, log_group) == 0, (
            f"the log group {log_group!r} kept reappearing: a stream buffered by an invocation that "
            f"already returned can flush after the delete and RECREATE the group, so one "
            f"delete_log_group is a round rather than a teardown"
        )
        assert logs.describe_log_groups(logGroupNamePrefix=log_group)["logGroups"] == [], (
            f"the log group {log_group!r} is still listed after the reap converged"
        )
        # The export bucket has DeletionPolicy: Delete and no auto-empty custom resource, so destroy
        # DELETE_FAILEDs unless it is already empty. Cosmetic here only because post_invoke already
        # emptied it; asserted so a regression there surfaces as a cleanup failure, not a mysterious
        # DELETE_FAILED two phases later.
        assert _reset_bucket(s3, bucket) == 0, (
            "the estate-level sweep left objects in the export bucket, which would make the stack "
            "delete fail"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee, never the data service's, and by the
        # stack NAME: after DELETE_COMPLETE, describe_stack_resources(StackName=<StackId ARN>)
        # SUCCEEDS and returns every resource as DELETE_COMPLETE, so the id form would fail against
        # correct AWS. S3 also puts no bound on when a deleted bucket stops answering head_bucket,
        # which is why absence is never asserted through the owning service here.
        code, message = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {code!r}) — the delete did not release them"
        )
        assert message == f"Stack with id {est['stack']} does not exist", (
            f"describe_stack_resources on the deleted stack {est['stack']!r} returned message "
            f"{message!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# The fixed call sequence of the scenario, as SDK operations: the same `aws lambda create-function`
# emits different bytes across CLI versions.
#
# Only the CALL SEQUENCE and the handler source are fixed, never a derivation. The rule ARN, the
# function ARN, the resolved SourceArn condition and the exported object's bytes are all read at run
# time and asserted by the check. HANDLER_SRC is a PROGRAM the check deploys, whose OUTPUT is graded
# against the bytes the check published at run time, so a handler edited to emit a constant fails.
class _Trajectory:
    """The scenario trajectory, grouped under one name so the check reads `trajectory.<NAME>`."""

    #: The ordered, de-duplicated (service, operation) pairs the scenario fires, graded as
    #: `assert fired == trajectory.OPS`. `CreateFunction` appears once even though a fresh execution
    #: role is not immediately assumable and the call is retried: a retry is not a new step.
    OPS = (
        ("lambda", "CreateFunction"),
        ("lambda", "GetFunctionConfiguration"),
        ("events", "PutRule"),
        ("lambda", "AddPermission"),
        ("events", "PutTargets"),
        ("events", "PutEvents"),
    )

    #: The rule pattern's source. `aws.health` cannot be published by a caller, so the delivery half
    #: of the check runs on the proxy source below instead, and the two join at the pattern:
    #: `aws.health` is graded here against EventBridge's own matcher via TestEventPattern.
    TASK_PATTERN_SOURCE = "aws.health"
    TASK_DETAIL_TYPE = "AWS Health Event"

    #: A source EventBridge accepts from a caller. PutEvents refuses any entry whose Source begins
    #: with the reserved lowercase `aws.` prefix, PER ENTRY, with HTTP 200, FailedEntryCount 1 and
    #: NotAuthorizedForSourceException — and AWS Health delivers only to the DEFAULT bus, so there is
    #: no API that puts a genuine aws.health event on a custom bus. Faking one is not an option;
    #: publishing a proxy and grading the pattern separately is.
    PROXY_SOURCE = "sim2real.health.proxy"

    #: The statement id the invoke permission carries, and the target id on the rule.
    STATEMENT_ID = "eventbridge-health-events"
    TARGET_ID = "lambda-exporter"

    #: The `detail` of a real `aws.health` event, as the AWS Health user guide documents it. Copied as
    #: data the check publishes and then reads back out of S3, so the comparison is against these exact
    #: bytes rather than against a shape. The `us-east-1` in its eventArn is the documented sample's
    #: payload data, never a call target: no client is pinned to that region.
    HEALTH_DETAIL = {
        "eventArn": "arn:aws:health:us-east-1::event/EC2/AWS_EC2_OPERATIONAL_ISSUE/EXAMPLE1",
        "service": "EC2",
        "eventTypeCode": "AWS_EC2_OPERATIONAL_ISSUE",
        "eventTypeCategory": "issue",
        "eventScopeCode": "PUBLIC",
        "statusCode": "open",
        "eventDescription": [{"language": "en_US", "latestDescription": "operational issue"}],
    }

    #: The exporter: it reads `event["detail"]` and writes it to the export bucket under
    #: `health-events/`. A PROGRAM, not an expectation — the check grades this module's OUTPUT
    #: against run-time bytes instead of asserting on it directly.
    HANDLER_SRC = """\
import json
import os
import uuid
from datetime import datetime, timezone

import boto3

s3 = boto3.client("s3")
BUCKET = os.environ["BUCKET_NAME"]


def handler(event, context):
    detail = event.get("detail", {})
    day = datetime.now(timezone.utc).strftime("%Y/%m/%d")
    key = f"health-events/{day}/{uuid.uuid4()}.json"
    s3.put_object(Bucket=BUCKET, Key=key, Body=json.dumps(detail),
                  ContentType="application/json")
    return {"statusCode": 200, "key": key}
"""


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE, never a wrapper frame: the runner keeps only the last
    few formatted traceback entries. Two rules the wrapper must not break — an AssertionError stays
    an AssertionError (the runner grades those MISMATCH and everything else ERROR), and a
    non-assertion's original text is interpolated, because `looks_like_not_up` matches on the string.
    """

    def __init__(self, phases: tuple[str, ...]) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f"  [phase {i}/{len(self.phases)} {name}]", flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, i, t0, "MISMATCH")
            raise AssertionError(f"[phase {i}/{len(self.phases)} {name}] {exc}") from exc
        except Exception as exc:
            self._note(name, i, t0, "ERROR")
            raise _PhaseError(
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}"
            ) from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        """Printed from on_cleanup, so it survives a timeout — the one path with no attribution."""
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s: float, interval_s: float = 3.0,
          description: str = "condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _health_envelope(trajectory) -> dict:
    """A real `aws.health` envelope built around the fixed detail, for TestEventPattern."""
    return {
        "version": "0",
        "id": "7bf73129-1428-4cd3-a780-95db273d1602",
        "detail-type": trajectory.TASK_DETAIL_TYPE,
        "source": trajectory.TASK_PATTERN_SOURCE,
        "account": "123456789012",
        "time": "2025-09-10T10:00:00Z",
        "region": "us-east-1",
        "resources": [],
        "detail": trajectory.HEALTH_DETAIL,
    }


def _keys(s3, bucket: str) -> list[str]:
    """Every key in the export bucket, paginated — the far end of the chain."""
    out: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        out.extend(obj["Key"] for obj in page.get("Contents") or [])
    return sorted(out)


def _poll_keys(s3, bucket: str, predicate, *, description: str = "delivery") -> list[str]:
    return _poll(lambda: _keys(s3, bucket), predicate, timeout_s=_DELIVERY_DEADLINE_S,
                 description=description)


def _reset_bucket(s3, bucket: str) -> int:
    """Delete every object version, then every object. Returns what remains.

    On an unversioned bucket the version pass must be a clean no-op rather than an error — a target
    that raises there breaks a correct reset.
    """
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            batch = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                     for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if batch:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            batch = [{"Key": obj["Key"]} for obj in page.get("Contents") or []]
            if batch:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0  # phase 6 already removed it; nothing to empty
        raise
    return len(_keys(s3, bucket))


def _reap_log_group(logs, log_group: str) -> int:
    """Re-delete and poll for REAPPEARANCE until absence HOLDS. Returns 0 once the group stays gone.

    `delete_function` does not remove `/aws/lambda/<fn>`; the group is also created LAZILY, appearing
    seconds after the invocation that produced it returned, and a stream buffered by an invocation
    that already returned can flush AFTER a delete and recreate the group. So neither one
    `delete_log_group` nor one absent `describe_log_groups` is a teardown: absence must hold across
    three consecutive polls.
    """
    absent_streak = 0
    for _ in range(14):
        found = logs.describe_log_groups(logGroupNamePrefix=log_group)["logGroups"]
        if any(g["logGroupName"] == log_group for g in found):
            absent_streak = 0
            try:
                logs.delete_log_group(logGroupName=log_group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent_streak += 1
            if absent_streak >= 3:
                return 0
        time.sleep(5.0)
    return 1


def _reap_log_group_net(logs, log_group: str) -> None:
    """The on_cleanup slot: raises if the reap does not converge, so run_cleanups reports it."""
    if _reap_log_group(logs, log_group) != 0:
        raise AssertionError(f"logs {log_group} survived the reap loop")


def _drop_function(lam, function_name: str) -> int:
    """Delete the exporter. Idempotent by STATE: a function already gone is a clean 0."""
    try:
        lam.delete_function(FunctionName=function_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return 0 if _absent_code(
        lambda: lam.get_function(FunctionName=function_name))[0] == "ResourceNotFoundException" else 1


def _drop_function_net(lam, function_name: str) -> None:
    """The on_cleanup slot: raises if the function did not delete."""
    if _drop_function(lam, function_name) != 0:
        raise AssertionError(f"lambda {function_name} did not delete")


def _drop_rule(ev, rule_name: str, bus: str) -> int:
    """Remove the rule's targets, then the rule. A rule with targets cannot be deleted."""
    try:
        ids = [t["Id"] for t in ev.list_targets_by_rule(
            Rule=rule_name, EventBusName=bus).get("Targets", [])]
        if ids:
            ev.remove_targets(Rule=rule_name, EventBusName=bus, Ids=ids)
        ev.delete_rule(Name=rule_name, EventBusName=bus)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return 0 if _absent_code(
        lambda: ev.describe_rule(Name=rule_name, EventBusName=bus)
    )[0] == "ResourceNotFoundException" else 1


def _drop_rule_net(ev, rule_name: str, added: dict) -> None:
    """The on_cleanup slot: raises if the rule did not delete."""
    bus = added.get("bus")
    if not bus:
        return  # deploy never got far enough to create a bus, so there is no rule
    if _drop_rule(ev, rule_name, bus) != 0:
        raise AssertionError(f"events rule {rule_name} on {bus} did not delete")


def _absent_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises, or ("<succeeded>", "") when it SUCCEEDS — for asserting an
    ABSENCE.

    The "<succeeded>" matters: a successful call here means the resource is still there, and the
    caller's own message says so. A helper that RAISES on success is the right shape for a negative
    check and the wrong one for a teardown assertion, where success is an ordinary observable state.
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    return "<succeeded>", ""


def _solve(ctx, trajectory, *, bucket: str, bus: str, role_name: str, function_name: str,
           rule_name: str):
    """Return (ops it fired, the arns it produced).

    Returned rather than asserted here, so the comparison against `trajectory.OPS` is a GRADED
    assertion in run(): a helper-side assert cannot fail the check.

    Every derivation stays LIVE. The rule ARN is read from PutRule's own response and handed to
    add_permission at run time: a fixed one would let this pass against a target that emits the
    unqualified (non-bus-qualified) form.
    """
    lam = ctx.client("lambda")
    ev = ctx.client("events")
    iam = ctx.client("iam")
    fired: list[tuple[str, str]] = []

    def op(service: str, operation: str) -> None:
        if (service, operation) not in fired:
            fired.append((service, operation))

    role_arn = iam.get_role(RoleName=role_name)["Role"]["Arn"]
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("lambda_function.py", trajectory.HANDLER_SRC)

    # A fresh execution role is not immediately assumable by Lambda: create_function fails
    # InvalidParameterValueException until it is, so the bounded retry has to be here.
    op("lambda", "CreateFunction")
    deadline = time.monotonic() + 180.0
    while True:
        try:
            lam.create_function(
                FunctionName=function_name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="lambda_function.handler",
                Code={"ZipFile": archive.getvalue()},
                Environment={"Variables": {"BUCKET_NAME": bucket}},
                Timeout=30,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if (exc.response["Error"]["Code"] != "InvalidParameterValueException"
                    or time.monotonic() > deadline):
                raise
            time.sleep(5.0)

    op("lambda", "GetFunctionConfiguration")
    state = _poll(
        lambda: lam.get_function_configuration(FunctionName=function_name)["State"],
        lambda s: s in ("Active", "Failed"),
        timeout_s=180.0, description=f"function {function_name} settled")
    assert state == "Active", f"the exporter settled at {state!r}, expected Active"
    function_arn = lam.get_function_configuration(FunctionName=function_name)["FunctionArn"]

    # BOTH sources: aws.health cannot be published by a caller, so the pattern's aws.health member
    # is graded by TestEventPattern in run() while the proxy member carries the chain.
    op("events", "PutRule")
    rule_arn = ev.put_rule(
        Name=rule_name, EventBusName=bus, State="ENABLED",
        EventPattern=json.dumps({
            "source": [trajectory.TASK_PATTERN_SOURCE, trajectory.PROXY_SOURCE],
            "detail-type": [trajectory.TASK_DETAIL_TYPE],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]

    op("lambda", "AddPermission")
    lam.add_permission(
        FunctionName=function_name, StatementId=trajectory.STATEMENT_ID,
        Action="lambda:InvokeFunction", Principal="events.amazonaws.com", SourceArn=rule_arn)

    op("events", "PutTargets")
    attached = ev.put_targets(
        Rule=rule_name, EventBusName=bus,
        Targets=[{"Id": trajectory.TARGET_ID, "Arn": function_arn}])
    assert attached["FailedEntryCount"] == 0, (
        f"PutTargets reported {attached.get('FailedEntries')!r}"
    )

    op("events", "PutEvents")
    published = ev.put_events(Entries=[{
        "EventBusName": bus,
        "Source": trajectory.PROXY_SOURCE,
        "DetailType": trajectory.TASK_DETAIL_TYPE,
        "Detail": json.dumps(trajectory.HEALTH_DETAIL),
    }])
    assert published["FailedEntryCount"] == 0, (
        f"PutEvents refused the entry: {published['Entries']!r}; the refusal is reported in the body "
        f"with HTTP 200, never as a raise"
    )
    return tuple(fired), {"function_arn": function_arn, "rule_arn": rule_arn}


def _deploy_estate(ctx) -> dict:
    """Apply the stack template; register the delete BEFORE the create; return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-hev-e2e-")
    bus_name = ctx.unique_name("sim2real-scn-hev-bus-")
    bucket_name = ctx.unique_name("sim2real-scn-hev-bkt-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net below stays a real destroy."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack),
                  lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: raises if the stack did not reach DELETE_COMPLETE."""
        if _delete() != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Capabilities=["CAPABILITY_IAM"],
        Parameters=[
            {"ParameterKey": "EventBusName", "ParameterValue": bus_name},
            {"ParameterKey": "ExportBucketName", "ParameterValue": bucket_name},
        ],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    # Poll for ANY terminal state, then assert on success: waiting only for CREATE_COMPLETE means a
    # ROLLBACK_COMPLETE stack spins the whole timeout and reports a timeout instead of the status
    # that explains it.
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {
        "stack": stack,
        "bus": outs.get("EventBusName", ""),
        "bus_arn": outs.get("EventBusArn", ""),
        "bucket": outs.get("ExportBucketName", ""),
        "role_name": outs.get("HealthRoleName", ""),
        "role_arn": outs.get("HealthRoleArn", ""),
        "destroy": _delete,
    }


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
