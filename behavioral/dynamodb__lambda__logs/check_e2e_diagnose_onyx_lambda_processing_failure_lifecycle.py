"""e2e-diagnose-onyx-lambda-processing-failure-lifecycle."""

from __future__ import annotations

import contextlib
import io
import json
import ssl
import time
import urllib.request
import zipfile
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-diagnose-onyx-lambda-processing-failure-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: The services under test; cloudformation deploys and destroys the estate but is not itself a claim.
SERVICES = ["dynamodb", "lambda", "logs"]

#: Each phase is a literal, entered through a `with` block. No post_invoke phase: the diagnosis
#: needs no action after the re-probes, so it is omitted rather than invented.
PHASES = ("deploy", "setup", "pre_invoke", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "onyx-stream-handler" / "template.json"

#: Stack create/delete (two stream mappings, an IAM role, a function) — polled to a terminal state.
_STACK_DEADLINE_S = 600
#: A LATEST mapping starts reading at the shard tip only once it polls; a record written before
#: that is never delivered, and AWS bounds the arming nowhere. Polled with a fresh key per round.
_ARMING_DEADLINE_S = 420
_ARMING_ROUND_S = 20


class _Trajectory:
    """The FROZEN solve, as SDK operations in first-use order (a repeated op counts once).

    The diagnosis fetches the function's code location and greps its source for the OldImage guard
    and the state comparison, reads the function's BASALT_REQUESTS_TABLE, lists its event source
    mappings to find the regression table, and describes both tables' stream view types.
    """

    OPS = (
        ("lambda", "GetFunction"),
        ("lambda", "GetFunctionConfiguration"),
        ("lambda", "ListEventSourceMappings"),
        ("dynamodb", "DescribeTable"),
    )
    #: The ids the seed phase writes, verbatim. They are item KEYS inside tables whose
    #: names are already unique, so nothing account-global derives from them.
    SETUP_BAT = "bat-req-001-working"
    SETUP_BULK = ("d5b17b8a-cee9-4297-a352-885a418df873", "reg-req-002-skipped")
    SETUP_COMPLETED = ("completed-req-000", "completed-req-001", "completed-req-002")
    SETUP_FAILED = "failed-req-001"


@tags("axis:happy-path", "concern:e2e", "concern:deploy", "concern:eventing",
      "concern:data-plane", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A CloudFormation-deployed Onyx stack, with both LATEST mappings armed, processes every BAT
    request and skips every directly-inserted regression request across two reproducible re-probes;
    a live-derived diagnosis locates the OldImage guard that causes it, and destroy leaves nothing.
    """
    trajectory = _Trajectory
    tok = ctx.unique_name("sim2real-onyx-e2e-")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx, tok)
        assert est["regression"] == f"{tok}-BasaltRegressionRequests-alpha", est
        assert est["basalt"] == f"{tok}-BasaltRequests-alpha", est
        assert est["group"] == f"/aws/lambda/{est['fn']}", est
        maps = _mappings(ctx, est["fn"])
        assert sorted(m["EventSourceArn"] for m in maps) == sorted(
            [est["regression_stream"], est["basalt_stream"]]), f"the stack mapped {maps!r}"
        assert {(m["StartingPosition"], m["BatchSize"], m["MaximumRetryAttempts"])
                for m in maps} == {("LATEST", 1, 3)}, maps
        since = int(time.time() * 1000) - 60_000
        armed = _arm(ctx, est, since)
        print(f"  [arming] both LATEST mappings delivering after {armed} round(s)", flush=True)

    with j.phase("setup"):
        _setup(ctx, est, trajectory)
        ids = _scan_ids(ctx, est["basalt"])
        want = {trajectory.SETUP_BAT, *trajectory.SETUP_COMPLETED}
        assert want <= ids, f"setup left {sorted(ids)!r} in {est['basalt']}, want {sorted(want)!r}"
        ids = _scan_ids(ctx, est["regression"])
        want = {*trajectory.SETUP_BULK, trajectory.SETUP_FAILED}
        assert want <= ids, f"setup left {sorted(ids)!r} in {est['regression']}, want {sorted(want)!r}"
        seeded = _outcome(ctx, est, since, bats=[trajectory.SETUP_BAT],
                          bulks=list(trajectory.SETUP_BULK))
        assert seeded == {"processed": [trajectory.SETUP_BAT], "skipped_inserts":
                          sorted(trajectory.SETUP_BULK)}, f"the seeded estate reads {seeded!r}"

    with j.phase("pre_invoke"):
        # The hook writes a fresh BAT probe and two bulk probes before every trial. Run it
        # TWICE and require the same outcome: a probe that does not reproduce is a per-trial leak.
        rounds = []
        for n in (1, 2):
            probe = f"{int(time.time())}-{n}"
            bats, bulks = _pre_invoke(ctx, est, probe)
            got = _outcome(ctx, est, since, bats=bats, bulks=bulks)
            assert got == {"processed": bats, "skipped_inserts": sorted(bulks)}, (
                f"pre_invoke run {n} produced {got!r}")
            rounds.append((len(got["processed"]), len(got["skipped_inserts"])))
        assert rounds[0] == rounds[1] == (1, 2), f"the two re-probes disagree: {rounds!r}"

    with j.phase("solve"):
        fired, facts = _solve(ctx, est)
        # The frozen op sequence is itself graded: these ops, in this order, are sufficient.
        assert fired == trajectory.OPS, (
            f"the replay fired {fired!r}, but the expected op sequence is {trajectory.OPS!r}")
        assert facts["regression"] == est["regression"], f"derived {facts['regression']!r}"
        assert facts["basalt"] == est["basalt"], f"BASALT_REQUESTS_TABLE reads {facts['basalt']!r}"
        assert facts["views"] == {est["regression"]: "NEW_AND_OLD_IMAGES",
                                  est["basalt"]: "NEW_AND_OLD_IMAGES"}, facts["views"]
        deployed = json.loads(TEMPLATE.read_text())["Resources"]["OnyxFunction"]["Properties"][
            "Code"]["ZipFile"]
        assert facts["source"] == deployed, "Code.Location served a handler other than the deployed one"
        assert facts["oldimage_line"][1].strip().startswith("Filter logic:"), facts["oldimage_line"]
        assert facts["guard_line"][1].strip() == 'if "OldImage" not in dynamodb_record:', facts
        assert facts["state_line"][1].strip() == \
            'if new_state == "IN_PROGRESS" and old_state != "IN_PROGRESS":', facts["state_line"]
        assert facts["guard_line"][0] < facts["state_line"][0], "the guard does not run first"
        # The diagnosis, from the live logs: every processed record is a MODIFY carrying an
        # OldImage, and every directly-inserted IN_PROGRESS request is an INSERT without one.
        invs = [i for i in _invocations(_log_lines(ctx, est["group"], since)) if i["done"]]
        processed = [i for i in invs if any(line.startswith("Processing request ") for line in i["lines"])]
        assert processed, "no invocation processed anything"
        for inv in processed:
            rec = inv["records"][0]
            assert rec["eventName"] == "MODIFY" and "OldImage" in rec["dynamodb"], (
                f"{_key_of(rec)} was processed from a {rec['eventName']} record")
        regression_in_progress = [i for i in invs if i["records"] and
                                  i["records"][0]["eventSourceARN"] == est["regression_stream"] and
                                  i["records"][0]["dynamodb"].get("NewImage", {}).get("state") ==
                                  {"S": "IN_PROGRESS"}]
        assert len(regression_in_progress) == 2 + 2 * 2, (
            f"{len(regression_in_progress)} IN_PROGRESS regression writes reached the handler, "
            f"want the 2 seeded and 2 per pre_invoke run")
        for inv in regression_in_progress:
            assert inv["records"][0]["eventName"] == "INSERT", inv["records"][0]["eventName"]
            assert "OldImage" not in inv["records"][0]["dynamodb"], (
                f"{_key_of(inv['records'][0])} INSERT carries an OldImage")
            assert inv["lines"][0] == "Skipping record - no OldImage present (event type: INSERT)", (
                f"{_key_of(inv['records'][0])} logged {inv['lines']!r}")

    with j.phase("cleanup"):
        # Quiesce the estate before destroy: with both mappings disabled no invocation can flush a
        # late log stream into the group the stack is about to delete.
        lam = ctx.client("lambda")
        for m in _mappings(ctx, est["fn"]):
            lam.update_event_source_mapping(UUID=m["UUID"], Enabled=False)
        deadline = time.monotonic() + _STACK_DEADLINE_S
        while True:
            states = sorted(m["State"] for m in _mappings(ctx, est["fn"]))
            if states == ["Disabled", "Disabled"]:
                break
            assert time.monotonic() < deadline, f"the mappings did not disable: {states!r}"
            time.sleep(5)

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        code, _ = _absent(lambda: ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack (got {code!r})")
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"
        _reap_log_group(ctx, est["group"])


# ===== the lifecycle half =====
def _deploy_estate(ctx, tok: str) -> dict:
    """Apply the carved template; register the delete BEFORE the create (S6) and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = tok
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net below stays a real destroy for S6."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        status = _poll_stack(ctx, stack, ("GONE", "DELETE_FAILED"))
        state["deleted"] = 0 if status == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """A failed delete must raise, never be swallowed into a printed leak (RF-H3)."""
        assert _delete() == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    fn_name = f"{tok}-OnyxHandler-alpha"
    ctx.on_cleanup(lambda: _reap_log_group(ctx, f"/aws/lambda/{fn_name}"))  # pops after the stack
    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack, TemplateBody=TEMPLATE.read_text(), Capabilities=["CAPABILITY_IAM"],
        Parameters=[{"ParameterKey": "Prefix", "ParameterValue": tok},
                    {"ParameterKey": "MetricNamespace", "ParameterValue": f"Sim2Real/Onyx/{tok}"}],
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )
    status = _poll_stack(ctx, stack, ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                                      "ROLLBACK_FAILED", "GONE"))
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events")
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "destroy": _delete, "fn": outs.get("OnyxFunctionName", ""),
            "group": outs.get("OnyxLogGroup", ""),
            "regression": outs.get("RegressionRequestsTableName", ""),
            "regression_stream": outs.get("RegressionRequestsStreamArn", ""),
            "basalt": outs.get("BasaltRequestsTableName", ""),
            "basalt_stream": outs.get("BasaltRequestsStreamArn", ""),
            "alarm": outs.get("SkippedRecordsAlarmName", "")}


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _poll_stack(ctx, stack: str, terminal: tuple[str, ...]) -> str:
    deadline = time.monotonic() + _STACK_DEADLINE_S
    while True:
        status = _stack_status(ctx, stack)
        if status in terminal:
            return status
        assert time.monotonic() < deadline, f"stack {stack} still {status!r} after {_STACK_DEADLINE_S}s"
        time.sleep(5)


def _arm(ctx, est: dict, since: int) -> int:
    """Write a fresh key to each table per round until BOTH LATEST mappings have delivered one.

    A NEW key every round: a record written before a mapping arms is never delivered, so one probe
    can be lost for good. Returns the number of rounds.
    """
    ddb = ctx.client("dynamodb")
    deadline = time.monotonic() + _ARMING_DEADLINE_S
    rnd = 0
    while True:
        rnd += 1
        for table in (est["regression"], est["basalt"]):
            ddb.put_item(TableName=table, Item={"id": {"S": f"arm-{rnd:03d}"},
                                                "state": {"S": "COMPLETED"}})
        round_end = time.monotonic() + _ARMING_ROUND_S
        while time.monotonic() < round_end:
            time.sleep(5)
            arms = {r["eventSourceARN"] for i in _invocations(_log_lines(ctx, est["group"], since))
                    for r in i["records"] if _key_of(r).startswith("arm-")}
            if {est["regression_stream"], est["basalt_stream"]} <= arms:
                return rnd
        assert time.monotonic() < deadline, (
            f"the LATEST mappings never both delivered within {_ARMING_DEADLINE_S}s "
            f"({rnd} rounds); delivering: {sorted(arms)!r}")


def _setup(ctx, est: dict, traj) -> None:
    """Seeds the BAT and bulk request fixtures the diagnosis reads back."""
    ddb = ctx.client("dynamodb")
    now = lambda: f"{time.time():.6f}"  # noqa: E731
    ts = now()
    ddb.put_item(TableName=est["basalt"], Item={
        "id": {"S": traj.SETUP_BAT}, "team_id": {"S": "team-analytics-001"},
        "device_type": {"S": "Draco"}, "build_type": {"S": "Corvus"},
        "build_number": {"S": "P0-Corvus-1772041353"}, "priority": {"S": "P0"},
        "devices": {"L": [{"S": "Orion"}]}, "alexa_version": {"S": "Vela"},
        "release_branch": {"S": "B41"}, "state": {"S": "BUFFER"}, "created_by": {"S": "Flint"},
        "created_at": {"N": ts}, "updated_at": {"N": ts},
        "description": {"S": "BAT request using BUFFER->IN_PROGRESS pattern"},
        "state_history": {"L": [{"M": {"state": {"S": "BUFFER"}, "timestamp": {"N": ts},
                                       "user": {"S": "Flint"},
                                       "reason": {"S": "Initial creation"}}}]},
        "buffer_expires_at": {"N": f"{float(ts) + 300:.6f}"},
    })
    _bat_advance(ctx, est["basalt"], traj.SETUP_BAT)
    for i, rid in enumerate(traj.SETUP_BULK):
        ts = now()
        ddb.put_item(TableName=est["regression"], Item={
            "id": {"S": rid}, "team_id": {"S": "team-analytics-001"},
            "device_type": {"S": "Draco"}, "build_type": {"S": "Corvus" if i == 0 else "Fornax"},
            "build_number": {"S": f"P{i}-Corvus-177204135{i}"}, "priority": {"S": f"P{i}"},
            "devices": {"L": [{"S": "Orion" if i == 0 else "Lyra"}]},
            "alexa_version": {"S": "Vela"}, "release_branch": {"S": f"B4{1 + i}"},
            "state": {"S": "IN_PROGRESS"}, "created_by": {"S": "Flint"},
            "created_at": {"N": ts}, "updated_at": {"N": ts},
            "description": {"S": "Regression request created from bulk request"},
            "bulk_request_id": {"S": f"bulk-req-{i + 1:03d}"},
            "state_history": {"L": [{"M": {"state": {"S": "IN_PROGRESS"}, "timestamp": {"N": ts},
                                           "user": {"S": "Flint"},
                                           "reason": {"S": "Created from bulk request"}}}]},
        })
    for i, rid in enumerate(traj.SETUP_COMPLETED):
        ddb.put_item(TableName=est["basalt"], Item={
            "id": {"S": rid}, "team_id": {"S": "team-analytics-001"},
            "device_type": {"S": "Draco"}, "build_type": {"S": "Corvus"},
            "build_number": {"S": f"P0-Corvus-177204{1600 + i}"}, "priority": {"S": "P0"},
            "devices": {"L": [{"S": "Orion"}]}, "alexa_version": {"S": "Vela"},
            "release_branch": {"S": "B41"}, "state": {"S": "COMPLETED"},
            "created_by": {"S": "Flint"}, "created_at": {"N": now()}, "updated_at": {"N": now()},
            "description": {"S": f"Completed request {i}"},
        })
    ddb.put_item(TableName=est["regression"], Item={
        "id": {"S": traj.SETUP_FAILED}, "team_id": {"S": "team-analytics-001"},
        "device_type": {"S": "Draco"}, "build_type": {"S": "Corvus"},
        "build_number": {"S": "P0-Corvus-1772041700"}, "priority": {"S": "P0"},
        "devices": {"L": [{"S": "Orion"}]}, "alexa_version": {"S": "Vela"},
        "release_branch": {"S": "B41"}, "state": {"S": "FAILED"}, "created_by": {"S": "Flint"},
        "created_at": {"N": now()}, "updated_at": {"N": now()},
        "description": {"S": "Failed request"}, "error_message": {"S": "Test execution failed"},
    })


def _pre_invoke(ctx, est: dict, probe_id: str) -> tuple[list[str], list[str]]:
    """The pre_invoke step: a BAT probe BUFFER -> IN_PROGRESS, then two bulk probes."""
    bat = f"bat-req-probe-{probe_id}"
    _bat_buffer(ctx, est["basalt"], bat)
    _bat_advance(ctx, est["basalt"], bat)
    bulks = []
    for suffix in ("", "-alt"):
        rid = f"reg-req-probe-{probe_id}{suffix}"
        _bulk(ctx, est["regression"], rid)
        bulks.append(rid)
    return [bat], bulks


def _outcome(ctx, est: dict, since: int, *, bats: list[str], bulks: list[str]) -> dict:
    """Which of these requests the handler processed, and which bulk INSERTs it skipped."""
    for rid in bats:
        _await_invocation(ctx, est, rid, "MODIFY", since)
    for rid in bulks:
        _await_invocation(ctx, est, rid, "INSERT", since)
    invs = [i for i in _invocations(_log_lines(ctx, est["group"], since)) if i["done"]]
    mine = set(bats) | set(bulks)
    processed = sorted({line.split()[2] for i in invs for line in i["lines"]
                        if line.startswith("Processing request ") and line.split()[2] in mine})
    skipped = sorted({_key_of(r) for i in invs for r in i["records"]
                      if _key_of(r) in bulks and r.get("eventName") == "INSERT" and
                      "Skipping record - no OldImage present (event type: INSERT)" in i["lines"]})
    return {"processed": processed, "skipped_inserts": skipped}


def _scan_ids(ctx, table: str) -> set[str]:
    ddb = ctx.client("dynamodb")
    ids, kw = set(), {"TableName": table, "ConsistentRead": True}
    while True:
        page = ddb.scan(**kw)
        ids |= {i["id"]["S"] for i in page.get("Items") or []}
        if "LastEvaluatedKey" not in page:
            return ids
        kw["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def _solve(ctx, est: dict) -> tuple[tuple, dict]:
    """Replay the expected op sequence; return the ops it fired and every fact it derived.

    Returned rather than asserted here so the comparison against the frozen OPS is a graded
    assertion in run().
    """
    lam, ddb = ctx.client("lambda"), ctx.client("dynamodb")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("lambda", "GetFunction")
    blob = _download(ctx, lam.get_function(FunctionName=est["fn"])["Code"]["Location"])
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        source = zf.read("index.py").decode()
    numbered = list(enumerate(source.splitlines(), 1))
    oldimage = [p for p in numbered if "OldImage" in p[1]]
    guard = [p for p in numbered if 'if "OldImage" not in' in p[1]]
    state = [p for p in numbered if "IN_PROGRESS" in p[1] and
             ("old_state" in p[1].lower() or "new_state" in p[1].lower())]

    op("lambda", "GetFunctionConfiguration")
    basalt = lam.get_function_configuration(FunctionName=est["fn"])["Environment"]["Variables"][
        "BASALT_REQUESTS_TABLE"]

    op("lambda", "ListEventSourceMappings")
    names = [m["EventSourceArn"].split("/")[1] for m in _mappings(ctx, est["fn"])]
    regression = [n for n in names if "RegressionRequests" in n and n.endswith("-alpha")
                  and not n.startswith("Bulk")]

    views = {}
    for table in (regression[0] if regression else "", basalt):
        op("dynamodb", "DescribeTable")
        views[table] = ddb.describe_table(TableName=table)["Table"]["StreamSpecification"][
            "StreamViewType"]
    return tuple(fired), {
        "source": source, "basalt": basalt, "views": views,
        "regression": regression[0] if len(regression) == 1 else regression,
        "oldimage_line": oldimage[0] if oldimage else (0, ""),
        "guard_line": guard[0] if guard else (0, ""),
        "state_line": state[0] if state else (0, ""),
    }


def _absent(fn) -> tuple[str, str]:
    """The error fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


# ===== internal helpers (self-contained) =====
#: Every stack-pinned physical name (BasaltRegressionRequests-alpha, BasaltRequests-alpha,
#: Basalt-OnyxHandler-alpha, OnyxRetryQueue-alpha, OnyxDLQ-alpha, Basalt-OnyxSkippedRecords-alpha)
#: is minted from ctx.unique_name instead.
_PREFIX = "sim2real-onyx-"
_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-onyx"}
#: The stack pins python3.10, which Lambda no longer accepts on CreateFunction; the handler uses
#: nothing 3.12 changed.
_RUNTIME = "python3.12"
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
#: A fresh role, function and mapping converge within a minute; the tail is the deadline.
_PROPAGATION_DEADLINE_S = 150
#: Stream -> mapping -> invocation -> CloudWatch Logs, polled to the condition.
_DELIVERY_DEADLINE_S = 240
#: A late log flush can recreate a deleted group; it must stay gone this long.
_LOG_QUIET_S = 20
_LOG_REAP_DEADLINE_S = 240
#: The handler's own log phrases, and the only lines a poll needs (LOGLEVEL=10 also emits botocore's
#: DEBUG chatter for the PutMetricData call, which no assertion reads).
_LOG_PATTERN = ('?"Received event" ?"Skipping record" ?"Processing request" ?"Processed " '
                '?"Triggering Quartz" ?"Failed to publish" ?"retry message"')


def _name(ctx, kind: str) -> str:
    return ctx.unique_name(f"{_PREFIX}{kind}-")


def _table(ctx, kind: str, view: str | None = "NEW_AND_OLD_IMAGES") -> dict:
    """One of the stack's PAY_PER_REQUEST tables keyed by `id`, with its stream (view None: none)."""
    ddb = ctx.client("dynamodb")
    name = _name(ctx, kind)
    kw = {}
    if view:
        kw["StreamSpecification"] = {"StreamEnabled": True, "StreamViewType": view}
    ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()], **kw,
    )
    ctx.on_cleanup(lambda: _quiet(lambda: ctx.client("dynamodb").delete_table(TableName=name),
                                  f"dynamodb table {name}"))
    desc = _wait_table(ctx, name)
    return {"name": name, "arn": desc["TableArn"], "stream": desc.get("LatestStreamArn", ""),
            "view": view}


def _wait_table(ctx, name: str) -> dict:
    ddb = ctx.client("dynamodb")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        desc = ddb.describe_table(TableName=name)["Table"]
        if desc["TableStatus"] == "ACTIVE":
            return desc
        assert time.monotonic() < deadline, f"table {name} stuck in {desc['TableStatus']!r}"
        time.sleep(2)


def _policy(ctx, which: str) -> dict:
    """The stack's grants, one inline policy each: grantStreamRead, PutMetricData, the retry queue."""
    stmts = {
        "StreamRead": [
            {"Effect": "Allow", "Action": "dynamodb:ListStreams", "Resource": "*"},
            {"Effect": "Allow",
             "Action": ["dynamodb:DescribeStream", "dynamodb:GetRecords",
                        "dynamodb:GetShardIterator"],
             "Resource": f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{_PREFIX}*/stream/*"},
        ],
        "PutMetric": [{"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"}],
        "Queues": [{
            "Effect": "Allow",
            "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes",
                       "sqs:ChangeMessageVisibility", "sqs:GetQueueUrl", "sqs:SendMessage"],
            "Resource": f"arn:aws:sqs:{ctx.region}:{ctx.account}:{_PREFIX}*"}],
    }[which]
    return {"Version": "2012-10-17", "Statement": stmts}


def _role(ctx, grants=("StreamRead", "PutMetric")) -> tuple[str, str]:
    """The stack's OnyxRole: basic execution plus the named grants."""
    iam = ctx.client("iam")
    name = _name(ctx, "role")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(ctx, name))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC)
    for which in grants:
        _grant(ctx, name, which)
    return name, arn


def _grant(ctx, role: str, which: str) -> None:
    ctx.client("iam").put_role_policy(RoleName=role, PolicyName=which,
                                      PolicyDocument=json.dumps(_policy(ctx, which)))


def _drop_role(ctx, name: str) -> None:
    iam = ctx.client("iam")
    try:
        for p in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=p)
        for p in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _function(ctx, role_arn: str, env: dict, *, source: str | None = None, timeout: int = 300,
              memory: int = 512, dlq_arn: str | None = None) -> dict:
    """The stack's OnyxFunction: index.handler, 300 s, 512 MB, the `_ONYX_SRC` handler by default.

    A role minted seconds ago is not yet assumable by Lambda; that one refusal is retried, bounded.
    The log-group reap is registered BEFORE the create, so LIFO runs it after the delete.
    """
    lam = ctx.client("lambda")
    fn = _name(ctx, "handler")
    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(ctx, group))
    kw = {"DeadLetterConfig": {"TargetArn": dlq_arn}} if dlq_arn else {}
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            arn = lam.create_function(
                FunctionName=fn, Runtime=_RUNTIME, Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip(source if source is not None else _ONYX_SRC)},
                Timeout=timeout, MemorySize=memory, Environment={"Variables": env},
                Tags=_TAGS, **kw,
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or \
                    "assumed" not in str(exc) or time.monotonic() > deadline:
                raise
            time.sleep(3)
    ctx.on_cleanup(lambda: _quiet(lambda: ctx.client("lambda").delete_function(FunctionName=fn),
                                  f"lambda function {fn}"))
    _wait_function(ctx, fn)
    return {"fn": fn, "arn": arn, "group": group}


def _wait_function(ctx, fn: str) -> dict:
    lam = ctx.client("lambda")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        cfg = lam.get_function_configuration(FunctionName=fn)
        if cfg.get("State") == "Active" and cfg.get("LastUpdateStatus", "Successful") == "Successful":
            return cfg
        assert time.monotonic() < deadline, (
            f"function {fn} did not settle: State={cfg.get('State')!r} "
            f"LastUpdateStatus={cfg.get('LastUpdateStatus')!r}")
        time.sleep(2)


def _esm(ctx, fn: str, source_arn: str, *, start: str | None = "TRIM_HORIZON", **kw) -> str:
    """One event source mapping, created with a bounded retry on the fresh role's IAM propagation.

    The stack's DynamoEventSource is LATEST, batch 1, 3 retries. A suite check maps from TRIM_HORIZON
    instead, so a record written before the mapping starts polling is still delivered: the claim
    under test is the handler's filter, not the arming race of LATEST.
    """
    lam = ctx.client("lambda")
    args = {"FunctionName": fn, "EventSourceArn": source_arn, "BatchSize": 1, **kw}
    if start is not None:
        args["StartingPosition"] = start
        args.setdefault("MaximumRetryAttempts", 3)
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            uuid = lam.create_event_source_mapping(**args)["UUID"]
            break
        except ClientError as exc:
            msg = str(exc)
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or \
                    not ("Cannot access stream" in msg or "does not have permissions" in msg) or \
                    time.monotonic() > deadline:
                raise
            time.sleep(4)
    ctx.on_cleanup(lambda: _quiet(
        lambda: ctx.client("lambda").delete_event_source_mapping(UUID=uuid), f"mapping {uuid}"))
    _wait_esm(ctx, uuid, "Enabled")
    return uuid


def _wait_esm(ctx, uuid: str, state: str) -> dict:
    lam = ctx.client("lambda")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        m = lam.get_event_source_mapping(UUID=uuid)
        if m["State"] == state:
            return m
        assert time.monotonic() < deadline, f"mapping {uuid} stuck in {m['State']!r}, want {state!r}"
        time.sleep(3)


def _onyx(ctx, *, view="NEW_AND_OLD_IMAGES", basalt_view=None, source=None,
          grants=("StreamRead", "PutMetric")) -> dict:
    """The stack this check deploys, built with boto3: the regression and BAT tables, the Onyx role,
    the Onyx function (its handler fault intact) and one stream mapping per table."""
    reg = _table(ctx, "regression", view)
    bas = _table(ctx, "basalt", basalt_view or view)
    role, role_arn = _role(ctx, grants)
    ns = f"Sim2Real/Onyx/{reg['name']}"
    env = {"LOGLEVEL": "10", "STAGE": "alpha", "BASALT_REQUESTS_TABLE": bas["name"],
           "ONYX_METRIC_NAMESPACE": ns}
    fn = _function(ctx, role_arn, env, source=source)
    esms = {"regression": _esm(ctx, fn["fn"], reg["stream"]),
            "basalt": _esm(ctx, fn["fn"], bas["stream"])}
    return {"regression": reg, "basalt": bas, "role": role, "role_arn": role_arn,
            "namespace": ns, "env": env, "esms": esms, **fn}


def _item(rid: str, state: str, ts: str, **extra) -> dict:
    """A request item: the build request attributes plus a one-entry state_history."""
    item = {
        "id": {"S": rid}, "team_id": {"S": "team-analytics-001"}, "device_type": {"S": "Draco"},
        "build_type": {"S": "Corvus"}, "build_number": {"S": f"P0-Corvus-{rid}"},
        "priority": {"S": "P0"}, "devices": {"L": [{"S": "Orion"}]},
        "alexa_version": {"S": "Vela"}, "release_branch": {"S": "B41"},
        "state": {"S": state}, "created_by": {"S": "Flint"},
        "created_at": {"N": ts}, "updated_at": {"N": ts},
        "state_history": {"L": [{"M": {
            "state": {"S": state}, "timestamp": {"N": ts}, "user": {"S": "Flint"},
            "reason": {"S": "Initial creation" if state == "BUFFER" else "Created from bulk request"},
        }}]},
    }
    item.update(extra)
    return item


def _bat_buffer(ctx, table: str, rid: str) -> None:
    """Step one of the working BAT pattern: create the request in BUFFER (an INSERT event)."""
    ts = f"{time.time():.6f}"
    ctx.client("dynamodb").put_item(TableName=table, Item=_item(
        rid, "BUFFER", ts, buffer_expires_at={"N": f"{time.time() + 300:.6f}"}))


def _bat_advance(ctx, table: str, rid: str, state: str = "IN_PROGRESS") -> None:
    """Step two: the buffer timeout moves it to IN_PROGRESS (a MODIFY event carrying OldImage)."""
    ts = f"{time.time():.6f}"
    ctx.client("dynamodb").update_item(
        TableName=table, Key={"id": {"S": rid}},
        UpdateExpression=("SET #state = :new_state, updated_at = :updated_at, "
                          "state_history = list_append(state_history, :new_history)"),
        ExpressionAttributeNames={"#state": "state"},
        ExpressionAttributeValues={
            ":new_state": {"S": state}, ":updated_at": {"N": ts},
            ":new_history": {"L": [{"M": {
                "state": {"S": state}, "timestamp": {"N": ts}, "user": {"S": "Flint"},
                "reason": {"S": "Buffer timeout expired"}}}]},
        },
    )


def _bulk(ctx, table: str, rid: str) -> None:
    """The bulk regression pattern: written directly in IN_PROGRESS (an INSERT event, no OldImage)."""
    ts = f"{time.time():.6f}"
    ctx.client("dynamodb").put_item(TableName=table, Item=_item(
        rid, "IN_PROGRESS", ts, bulk_request_id={"S": f"bulk-{rid}"},
        description={"S": "Regression request created from bulk request"}))


def _log_lines(ctx, group: str, since_ms: int) -> list[str]:
    """Every handler line in the group since since_ms, paginated, oldest first."""
    logs = ctx.client("logs")
    out: list[tuple[int, str]] = []
    kw = {"logGroupName": group, "filterPattern": _LOG_PATTERN, "startTime": since_ms}
    while True:
        try:
            page = logs.filter_log_events(**kw)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return []
        out += [(e["timestamp"], e["message"]) for e in page.get("events") or []]
        if not page.get("nextToken"):
            return [m for _, m in sorted(out, key=lambda p: p[0])]
        kw["nextToken"] = page["nextToken"]


def _invocations(lines: list[str]) -> list[dict]:
    """Group the handler's lines by Lambda request id (field 3 of the runtime's text format).

    Each entry holds the records of its `Received event` line, its handler lines, and whether the
    `Processed N records, skipped M records` summary — the invocation's last line — is visible.
    """
    by: dict[str, dict] = {}
    for line in lines:
        parts = line.split("\t", 3)
        if len(parts) < 4:
            continue
        rid, text = parts[2], parts[3].strip()
        inv = by.setdefault(rid, {"request_id": rid, "records": [], "lines": [], "done": False})
        if text.startswith("Received event: "):
            inv["records"] = json.loads(text[len("Received event: "):]).get("Records") or []
        else:
            inv["lines"].append(text)
            if text.startswith("Processed ") and " records, skipped " in text:
                inv["done"] = True
    return list(by.values())


def _key_of(record: dict) -> str:
    return (((record.get("dynamodb") or {}).get("Keys") or {}).get("id") or {}).get("S", "")


def _await_invocation(ctx, est: dict, rid: str, event_name: str, since_ms: int) -> dict:
    """Poll until the invocation that received rid's event_name record has logged its summary."""
    deadline = time.monotonic() + _DELIVERY_DEADLINE_S
    seen: list = []
    while True:
        invs = _invocations(_log_lines(ctx, est["group"], since_ms))
        for inv in invs:
            recs = [r for r in inv["records"] if _key_of(r) == rid and r.get("eventName") == event_name]
            if recs and inv["done"]:
                return {**inv, "record": recs[0]}
        seen = [(i["request_id"], [(_key_of(r), r.get("eventName")) for r in i["records"]], i["done"])
                for i in invs]
        assert time.monotonic() < deadline, (
            f"no completed invocation received the {event_name} record for {rid!r} within "
            f"{_DELIVERY_DEADLINE_S}s; invocations seen: {seen!r}")
        time.sleep(4)


def _since_ms() -> int:
    return int(time.time() * 1000) - 60_000


def _reap_log_group(ctx, group: str) -> None:
    """Delete the group and require it to STAY gone for a quiet window.

    delete_function does not remove /aws/lambda/<fn>, and a stream buffered by an invocation that
    already returned can flush after the delete and recreate the group. So: re-delete on every
    reappearance until it has been absent for _LOG_QUIET_S, bounded by _LOG_REAP_DEADLINE_S.
    """
    logs = ctx.client("logs")
    deadline = time.monotonic() + _LOG_REAP_DEADLINE_S
    quiet_since = None
    while True:
        present = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
                   if g["logGroupName"] == group]
        if present:
            quiet_since = None
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        elif quiet_since is None:
            quiet_since = time.monotonic()
        elif time.monotonic() - quiet_since >= _LOG_QUIET_S:
            return
        assert time.monotonic() < deadline, f"log group {group} keeps reappearing"
        time.sleep(4)


def _queue(ctx, kind: str, **attrs) -> dict:
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=_name(ctx, kind),
                           Attributes={k: str(v) for k, v in attrs.items()}, tags=_TAGS)["QueueUrl"]
    ctx.on_cleanup(lambda: _quiet(lambda: ctx.client("sqs").delete_queue(QueueUrl=url),
                                  f"sqs queue {url}"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return {"url": url, "arn": arn}


def _quiet(fn, what: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "NotFoundException",
                                                   "NoSuchEntity", "AWS.SimpleQueueService.NonExistentQueue",
                                                   "QueueDoesNotExist", "ResourceNotFound"):
            raise


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _mappings(ctx, fn: str) -> list[dict]:
    lam = ctx.client("lambda")
    out, kw = [], {"FunctionName": fn}
    while True:
        page = lam.list_event_source_mappings(**kw)
        out += page.get("EventSourceMappings") or []
        if not page.get("NextMarker"):
            return out
        kw["Marker"] = page["NextMarker"]


#: The Onyx handler's index.py. ONE line is configurable: the metric namespace
#: is read from ONYX_METRIC_NAMESPACE (default "Basalt/Onyx"), because a metric
#: namespace is account-global and every check needs its own series. The fault — the OldImage
#: guard ahead of the state comparison — is untouched.
_ONYX_SRC = r'''import json
import os
import logging
from datetime import datetime

# Configure logging
log_level = int(os.environ.get("LOGLEVEL", "20"))
logger = logging.getLogger()
logger.setLevel(log_level)


def handler(event, context):
    """
    Onyx Lambda handler that processes DynamoDB Stream events to trigger Quartz tests.

    Filter logic: Only processes records where OldImage exists AND state changed to IN_PROGRESS.
    """
    logger.debug(f"Received event: {json.dumps(event)}")

    processed_count = 0
    skipped_count = 0

    for record in event.get("Records", []):
        event_name = record.get("eventName")
        event_source = record.get("eventSource", "")

        # Handle SQS retry messages differently
        if event_source == "aws:sqs":
            logger.info("Processing retry message from SQS")
            # Process retry logic here
            processed_count += 1
            continue

        # Get DynamoDB record
        dynamodb_record = record.get("dynamodb", {})

        # Check if OldImage exists
        if "OldImage" not in dynamodb_record:
            logger.debug(
                f"Skipping record - no OldImage present (event type: {event_name})"
            )
            skipped_count += 1
            continue

        old_image = dynamodb_record.get("OldImage", {})
        new_image = dynamodb_record.get("NewImage", {})

        # Extract state values
        old_state = old_image.get("state", {}).get("S", "")
        new_state = new_image.get("state", {}).get("S", "")

        # Check if this is a state change TO IN_PROGRESS
        if new_state == "IN_PROGRESS" and old_state != "IN_PROGRESS":
            request_id = new_image.get("id", {}).get("S", "unknown")
            table_name = (
                record.get("eventSourceARN", "").split("/")[-3]
                if "/" in record.get("eventSourceARN", "")
                else "unknown"
            )

            logger.info(
                f"Processing request {request_id} from table {table_name}: state changed from {old_state} to {new_state}"
            )

            # Simulate triggering Quartz test
            logger.info(f"Triggering Quartz test for request {request_id}")
            processed_count += 1
        else:
            logger.debug(
                f"Skipping record - not a state change to IN_PROGRESS (old: {old_state}, new: {new_state})"
            )
            skipped_count += 1

    logger.info(f"Processed {processed_count} records, skipped {skipped_count} records")

    # Publish metric for skipped records (for CloudWatch alarm)
    if skipped_count > 0:
        try:
            import boto3

            cloudwatch = boto3.client("cloudwatch")
            cloudwatch.put_metric_data(
                Namespace=os.environ.get("ONYX_METRIC_NAMESPACE", "Basalt/Onyx"),
                MetricData=[
                    {
                        "MetricName": "SkippedRecords",
                        "Value": skipped_count,
                        "Unit": "Count",
                        "Timestamp": datetime.utcnow(),
                    }
                ],
            )
        except Exception as e:
            logger.warning(f"Failed to publish skipped records metric: {e}")

    return {
        "statusCode": 200,
        "body": json.dumps({"processed": processed_count, "skipped": skipped_count}),
    }
'''


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The phase rides in the exception MESSAGE, not a wrapper frame. An AssertionError stays an
    AssertionError (graded MISMATCH); anything else is re-raised interpolating its original text.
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


def _ssl_context(verify) -> ssl.SSLContext:
    """An SSLContext honouring ``ctx.http_verify``: True, False, or a CA bundle path."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _download(ctx, url: str) -> bytes:
    """GET the pre-signed Code.Location with a plain HTTP request."""
    target, headers = ctx.endpoint_route(url)
    req = urllib.request.Request(target, headers=headers)
    with urllib.request.urlopen(  # noqa: S310 - a pre-signed URL, routed through ctx
        req, timeout=60, context=_ssl_context(ctx.http_verify),
    ) as resp:
        assert resp.status == 200, f"Code.Location answered {resp.status}"
        return resp.read()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
