"""e2e-ddbkds-list-streaming-tables-all-regions-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-ddbkds-list-streaming-tables-all-regions-lifecycle"

#: Both `e2e` and `lifecycle` -- the pair the check lint uses to tell this shape from ordinary CRUD round
#: trips. The leading `deploy` token is what makes the check lint require the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services. CloudFormation is exercised hard, but as INFRASTRUCTURE of the replay
#: (its deploy/destroy front-end), not as what is under test.
SERVICES = ["dynamodb", "kinesis"]

#: Execution order as a literal, entered through `with` blocks.
#:
#: FOUR phases -- the floor -- and every omission is a measurement. The task ships neither a
#: `pre_invoke/` nor a `post_invoke/` hook (scan.json: has_pre_invoke=false, has_post_invoke=false);
#: it is read-only introspection with nothing to reset or restore. `setup` is omitted because the
#: scenario has no `setup_*.py` (scenario.setup_scripts == []) and the one custom resource in the
#: carved stack (`TableResourcePolicy`, a PutResourcePolicy on the NON-streaming table) seeds nothing
#: the task's derivation reads.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ddbkds-stream-estate" / "template.json"

#: Stack create/delete and destination-status budget, in seconds. Declared as an explicit >300 s
#: deadline because that is the only lever that lifts the suite past the 300 s default.
_STACK_DEADLINE_S = 600

_SETTLED = ("ACTIVE", "DISABLED", "ENABLE_FAILED")


# ===== inlined estate: trajectory =====
# The FROZEN solve sequence for databases-and-storage/list-dynamodb-kinesis-streams-all-regions.
#
# Held as SDK operations rather than as CLI argv, because argv would freeze the
# toolchain too. Per allowed region, in
# order: ListTables, then DescribeKinesisStreamingDestination per listed table, keeping a table iff
# one of its destinations is ACTIVE. Each entry is (region role, service,
# operation), recorded the FIRST time it is issued, so pagination and the table count do not move the
# sequence. Roles, not region names, so the sequence is the same on any target region.
#
# ONE deliberate deviation from the argv: the describe loop is restricted to this run's token
# prefix. The account is shared over time, and describing a table a concurrent run is deleting
# races to ResourceNotFoundException; the per-table rule is unchanged.

_TRAJ_OPS = (
    ("home", "dynamodb", "ListTables"),
    ("home", "dynamodb", "DescribeKinesisStreamingDestination"),
    ("peer", "dynamodb", "ListTables"),
    ("peer", "dynamodb", "DescribeKinesisStreamingDestination"),
)

#: The equivalent CLI argv, kept for comparison only; nothing executes it.
_TRAJ_UPSTREAM_ARGV = (
    ("aws", "dynamodb", "list-tables", "--region", "$REGION", "--query", "TableNames[]",
     "--output", "text"),
    ("aws", "dynamodb", "describe-kinesis-streaming-destination", "--region", "$REGION",
     "--table-name", "$TABLE", "--query",
     "KinesisDataStreamDestinations[?DestinationStatus=='ACTIVE'].StreamArn", "--output", "text"),
)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:e2e", "concern:eventing",
      "plane:control")
def run(ctx) -> None:
    """The full lifecycle reproduces in both scenario regions: deploy a stream, a streaming table
    and a plain table, derive the all-regions inventory with a fixed operation sequence, release the
    streaming bindings, then destroy both stacks -- each phase depends on the one before.
    """
    tok = ctx.unique_name("sim2real-ddbkds-e2e-")
    # Region-pinned on purpose: the scenario's two allowed regions are us-east-1 and us-west-2, and
    # the peer is whichever of them the target is not.
    regions = {"home": ctx.region, "peer": "us-east-1" if ctx.region != "us-east-1" else "us-west-2"}

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estates(ctx, tok, regions)
        for role, region in regions.items():
            e = est[role]
            assert e["stream_arn"].split(":")[3] == region, (
                f"the {role} stack's stream ARN {e['stream_arn']!r} is not in {region!r}"
            )
            desc = ctx.client("dynamodb", region=region).describe_table(
                TableName=e["streaming"])["Table"]
            throughput = desc["ProvisionedThroughput"]
            assert (throughput["ReadCapacityUnits"], throughput["WriteCapacityUnits"]) == (5, 5), (
                f"the {role} streaming table declares 5/5 provisioned throughput, it reports "
                f"{throughput!r}"
            )
            # CREATE_COMPLETE does not wait for the destination: poll it to its settled state.
            dests = _settle(ctx, e["streaming"], region)
            assert [(d["StreamArn"], d["DestinationStatus"]) for d in dests] == [
                    (e["stream_arn"], "ACTIVE")], (
                f"KinesisStreamSpecification on the {role} table produced {dests!r}, expected one "
                f"ACTIVE destination on {e['stream_arn']!r}"
            )
            plain = _destinations(ctx, e["plain"], region)
            assert plain == [], (
                f"the {role} table with no KinesisStreamSpecification describes {plain!r}, "
                f"expected no destinations"
            )

    with j.phase("solve"):
        answer, fired = _solve(ctx, tok, regions)
        # The fixed operation sequence is graded: this sequence was sufficient and nothing
        # outside it was needed.
        assert fired == _TRAJ_OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_TRAJ_OPS!r}"
        )
        want = {role: {est[role]["streaming"]: [est[role]["stream_arn"]]} for role in regions}
        assert answer == want, (
            f"the all-regions inventory is {answer!r}, expected exactly one streaming table per "
            f"region on its own region's stream: {want!r}"
        )
        lines = sorted(f"{t} in the {regions[role]} region"
                       for role, found in answer.items() for t in found)
        assert len(lines) == len(regions), (
            f"the rendered answer names {lines!r}, expected one line per allowed region"
        )

    with j.phase("cleanup"):
        for role, region in regions.items():
            e = est[role]
            resp = ctx.client("dynamodb", region=region).disable_kinesis_streaming_destination(
                TableName=e["streaming"], StreamArn=e["stream_arn"])
            assert resp["DestinationStatus"] == "DISABLING", (
                f"releasing the {role} binding answered {resp['DestinationStatus']!r}, "
                f"expected DISABLING"
            )
        for role, region in regions.items():
            e = est[role]
            dests = _poll(lambda e=e, r=region: _destinations(ctx, e["streaming"], r),
                          lambda ds: [d["DestinationStatus"] for d in ds] == ["DISABLED"],
                          timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                          description=f"the {role} binding DISABLED")
            assert dests[0]["StreamArn"] == e["stream_arn"], (
                f"the released {role} binding must stay listed on its stream, got {dests!r}"
            )
        after, _ = _solve(ctx, tok, regions)
        assert after == {role: {} for role in regions}, (
            f"with every binding DISABLED the inventory must be empty in every region, got {after!r}"
        )

    with j.phase("destroy"):
        for role in regions:
            assert est[role]["destroy"]() == 0, (
                f"the {role} stack's deletion did not reach DELETE_COMPLETE"
            )
        for role, region in regions.items():
            # CloudFormation's OWN guarantee, by stack NAME: a deleted stack no longer
            # describes its resources.
            stack = est[role]["stack"]
            got = _absent_code(lambda r=region, s=stack: ctx.client(
                "cloudformation", region=r).describe_stack_resources(StackName=s))
            assert got == ("ValidationError", f"Stack with id {stack} does not exist"), (
                f"CloudFormation's response to describing the deleted {role} stack {stack!r} is "
                f"{got!r}, expected ('ValidationError', 'Stack with id {stack} does not exist')"
            )
            assert est[role]["destroy"]() == 0, f"a second {role} destroy must be a clean no-op"


# ===== helpers =====


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE, not a wrapper frame. An AssertionError stays an
    AssertionError (the runner grades those MISMATCH and everything else ERROR), and a
    non-assertion's original text is interpolated, because the "emulator never came up" signal is
    derived from the detail string.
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
        """Printed from on_cleanup, so it survives a timeout -- the one path with no attribution."""
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check -- for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _stack_status(ctx, stack: str, region: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation", region=region).describe_stacks(
            StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estates(ctx, tok: str, regions: dict) -> dict:
    """Apply the carved template once per region; register each delete BEFORE its create (S6).

    Both creates are issued before either is polled, so the two regions provision concurrently."""
    ctx.verify_account_safety()
    est: dict = {}
    for role, region in regions.items():
        cfn = ctx.client("cloudformation", region=region)
        stack = f"{tok}-{role}"
        names = {"StreamName": f"{tok}-{role}-cdc", "StreamTableName": f"{tok}-{role}-streaming",
                 "PlainTableName": f"{tok}-{role}-plain"}
        destroy = _make_destroy(ctx, stack, region)

        def _delete_net(destroy=destroy, stack=stack) -> None:
            """The on_cleanup slot: same destroy as the body uses; a failed delete raises (RF-H3)."""
            rc = destroy()
            assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE during cleanup"

        ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply strands nothing
        cfn.create_stack(
            StackName=stack,
            TemplateBody=TEMPLATE.read_text(),
            Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in names.items()],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        est[role] = {"stack": stack, "destroy": destroy}
    for role, region in regions.items():
        stack = est[role]["stack"]
        status = _poll(
            lambda s=stack, r=region: _stack_status(ctx, s, r),
            lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                            "ROLLBACK_FAILED", "GONE"),
            timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
            description=f"stack {stack} reached a terminal state")
        assert status == "CREATE_COMPLETE", (
            f"stack {stack} in {region} reached {status!r}, not CREATE_COMPLETE -- read its stack "
            f"events for the resource that failed"
        )
        outs = {o["OutputKey"]: o["OutputValue"]
                for o in ctx.client("cloudformation", region=region).describe_stacks(
                    StackName=stack)["Stacks"][0].get("Outputs", [])}
        assert sorted(outs) == ["PlainTableName", "StreamArn", "StreamTableName"], (
            f"stack {stack} produced outputs {sorted(outs)!r}"
        )
        est[role].update(streaming=outs["StreamTableName"], plain=outs["PlainTableName"],
                         stream_arn=outs["StreamArn"])
        assert est[role]["streaming"] == f"{tok}-{role}-streaming", (
            f"the {role} StreamTableName output is {est[role]['streaming']!r}"
        )
    return est


def _make_destroy(ctx, stack: str, region: str):
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net stays a real destroy for S6."""
        if state["deleted"] is not None:
            return state["deleted"]
        ctx.client("cloudformation", region=region).delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack, region),
                  lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack, region) == "GONE" else 1
        return state["deleted"]

    return _delete


def _destinations(ctx, table: str, region: str) -> list:
    return ctx.client("dynamodb", region=region).describe_kinesis_streaming_destination(
        TableName=table)["KinesisDataStreamDestinations"]


def _settle(ctx, table: str, region: str) -> list:
    """Poll until no destination on `table` is in a transitional status."""
    return _poll(lambda: _destinations(ctx, table, region),
                 lambda ds: bool(ds) and all(d["DestinationStatus"] in _SETTLED for d in ds),
                 timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                 description=f"the streaming destination on {table} in {region} settles")


def _solve(ctx, tok: str, regions: dict) -> tuple[dict, tuple]:
    """Run the fixed operation sequence; return ({role: {table: [active stream arns]}}, ops fired).

    Returned rather than asserted here so every comparison is a GRADED assertion in run(). The
    derivation stays live: which tables qualify is computed from the responses read at run time.
    """
    fired: list = []

    def op(role: str, service: str, name: str) -> None:
        if (role, service, name) not in fired:
            fired.append((role, service, name))

    answer: dict = {}
    for role, region in regions.items():
        ddb = ctx.client("dynamodb", region=region)
        names: list = []
        start = None
        while True:
            op(role, "dynamodb", "ListTables")
            page = ddb.list_tables(**({"ExclusiveStartTableName": start} if start else {}))
            names.extend(n for n in page["TableNames"] if n.startswith(tok))
            start = page.get("LastEvaluatedTableName")
            if not start:
                break
        found: dict = {}
        for name in sorted(names):
            op(role, "dynamodb", "DescribeKinesisStreamingDestination")
            dests = ddb.describe_kinesis_streaming_destination(
                TableName=name)["KinesisDataStreamDestinations"]
            active = sorted(d["StreamArn"] for d in dests if d["DestinationStatus"] == "ACTIVE")
            if active:
                found[name] = active
        answer[role] = found
    return answer, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
