"""e2e-ddb-sfa-scan-filter-by-attribute-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-ddb-sfa-scan-filter-by-attribute-lifecycle"

#: Both `e2e` and `lifecycle` -- the pair the check lint keys on; the leading `deploy` makes the check lint require
#: the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service only. CloudFormation is infrastructure of the replay.
SERVICES = ["dynamodb"]

#: FIVE phases. There is no `pre_invoke` or `post_invoke` phase: the task is
#: read-only introspection, so there is nothing to reset or restore. The `setup` phase seeds the
#: stack's six items.
PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ddb-sfa-items" / "template.json"

#: The stack poll budget, in seconds (>300 s, which lifts the suite wrapper past its default).
_STACK_DEADLINE_S = 600


# ===== inlined estate: seed =====
# What the carved-away `AwsCustomResource PopulateItems` (a single BatchWriteItem) would have
# written, VERBATIM the stack's `items` array: six items under an `id` (S) +
# `timestamp` (N) key, of which exactly three carry the sparse `status` attribute the scan filters
# on. Every count below is derived from these bytes, so a re-typed copy would silently weaken the
# assertions.
_SEED_ITEMS = (
    {"id": {"S": "user-001"}, "timestamp": {"N": "1700000000"}, "status": {"S": "active"},
     "category": {"S": "premium"}, "score": {"N": "95"}, "name": {"S": "John Doe"},
     "email": {"S": "john@example.com"}},
    {"id": {"S": "user-002"}, "timestamp": {"N": "1700000001"}, "status": {"S": "inactive"},
     "category": {"S": "basic"}, "score": {"N": "67"}, "name": {"S": "Jane Smith"},
     "email": {"S": "jane@example.com"}},
    {"id": {"S": "user-003"}, "timestamp": {"N": "1700000002"}, "status": {"S": "active"},
     "category": {"S": "premium"}, "score": {"N": "88"}, "name": {"S": "Bob Wilson"},
     "email": {"S": "bob@example.com"}},
    {"id": {"S": "website-001"}, "timestamp": {"N": "1700000003"}, "category": {"S": "websites"},
     "score": {"N": "70"}, "name": {"S": "website1.com"}},
    {"id": {"S": "website-002"}, "timestamp": {"N": "1700000004"}, "category": {"S": "websites"},
     "score": {"N": "50"}, "name": {"S": "website2.com"}},
    {"id": {"S": "website-003"}, "timestamp": {"N": "1700000005"}, "category": {"S": "websites"},
     "score": {"N": "72"}, "name": {"S": "website3.com"}},
)



class _Trajectory:
    """The FIXED op sequence for the scan-filter-by-attribute scenario this check replays.

    Verified against real AWS, then fixed as SDK operations rather than the equivalent CLI argv
    (argv would freeze the toolchain too). ONE op: a strongly consistent Scan with
    `attribute_exists(#a)`, `#a` bound to the attribute name read from the stack's `AttributeNames`
    output. The single deviation from the CLI form below is ConsistentRead=True: an eventually
    consistent scan straight after seeding may legitimately come back short. The total and the
    per-status tally are NOT fixed: they are derived at run time from the bytes the scan returns.
    """

    OPS = (("dynamodb", "Scan[FilterExpression=attribute_exists(#a),ConsistentRead=True]"),)

    #: The equivalent CLI invocation, executed by NOBODY; its pinned region is
    #: written as $REGION here: the replay always runs in ctx.region.
    UPSTREAM_ARGV = (
        ("aws", "dynamodb", "scan", "--region", "$REGION", "--table-name", "$TABLE_NAME",
         "--filter-expression", "attribute_exists(#a)",
         "--expression-attribute-names", '{"#a":"$ATTRIBUTE_NAMES"}',
         "--query", "Items", "--output", "json"),
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:deploy", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """Deploy, seed, scan and destroy chain through a table: a FROZEN attribute_exists scan derives
    3 items / 2 active / 1 inactive from the stack's own exported attribute name, and the table and
    stack are both gone at the end.
    """
    table = ctx.unique_name("sim2real-ddbsfa-e2e-")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx, table)
        assert est["table"] == table, f"the stack's TableName output is {est['table']!r}, expected {table!r}"
        assert est["attr"] == "status", (
            f"the stack's AttributeNames output is {est['attr']!r}, expected 'status'"
        )
        desc = ctx.client("dynamodb").describe_table(TableName=table)["Table"]
        assert est["arn"] == desc["TableArn"], (
            f"the stack's TableArn output is {est['arn']!r}, DescribeTable reports {desc['TableArn']!r}"
        )
        assert desc["KeySchema"] == [{"AttributeName": "id", "KeyType": "HASH"},
                                     {"AttributeName": "timestamp", "KeyType": "RANGE"}], (
            f"the deployed key schema is {desc['KeySchema']!r}, expected id HASH + timestamp RANGE"
        )
        assert desc.get("BillingModeSummary", {}).get("BillingMode") == "PAY_PER_REQUEST", (
            f"BillingModeSummary is {desc.get('BillingModeSummary')!r}, expected PAY_PER_REQUEST"
        )
        held = _read_all(ctx, table)
        assert held == {}, f"the freshly deployed table already holds {sorted(held)!r}"

    with j.phase("setup"):
        ctx.on_cleanup(lambda: _clear_net(ctx, table))  # net for the cleanup phase
        resp = ctx.client("dynamodb").batch_write_item(
            RequestItems={table: [{"PutRequest": {"Item": i}} for i in _SEED_ITEMS]})
        assert resp["UnprocessedItems"] == {}, (
            f"BatchWriteItem left {resp['UnprocessedItems']!r} unprocessed while seeding"
        )
        stored = _read_all(ctx, table)
        want = {i["id"]["S"]: i for i in _SEED_ITEMS}
        assert stored == want, (
            f"the seeded state is {stored!r}, expected the estate's exact bytes {want!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, table, est["attr"])
        # The fixed op sequence is GRADED.
        assert fired == _Trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}"
        )
        expected_ids = sorted(i["id"]["S"] for i in _SEED_ITEMS if est["attr"] in i)
        assert answer["ids"] == expected_ids, (
            f"the trajectory returned {answer['ids']!r}, expected the items carrying "
            f"{est['attr']!r}: {expected_ids!r}"
        )
        assert answer["scanned"] == len(_SEED_ITEMS), (
            f"the trajectory examined {answer['scanned']!r} items, expected all {len(_SEED_ITEMS)}"
        )
        assert (answer["total"], answer["active"], answer["inactive"]) == (3, 2, 1), (
            f"the trajectory derives total={answer['total']!r} active={answer['active']!r} "
            f"inactive={answer['inactive']!r}, expected 3 / 2 / 1"
        )

    with j.phase("cleanup"):
        # COSMETIC, and it says so: a DynamoDB table is deleted with its items, so destroy does not
        # depend on this. Graded because the per-trial contract is an empty table again.
        assert _clear(ctx, table) == 0, "cleanup left items in the seeded table"
        left = _read_all(ctx, table)
        assert left == {}, f"the table still holds {sorted(left)!r} after cleanup"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # CloudFormation's own guarantee, by stack NAME, never the data service's.
        err = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        want = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert err == want, (
            f"CloudFormation's refusal for the deleted stack {est['stack']!r} is {err!r}, "
            f"expected {want!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained plumbing =====


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check."""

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


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check -- for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx, table: str) -> dict:
    """Apply the carved template; register the delete BEFORE the create (S6) and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-ddbsfa-e2e-stk-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net below stays a real destroy for S6."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: same body as `_delete`, surfaced so a failed delete raises."""
        assert _delete() == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "TableName", "ParameterValue": table}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "table": outs.get("TableName", ""), "arn": outs.get("TableArn", ""),
            "attr": outs.get("AttributeNames", ""), "destroy": _delete}


def _read_all(ctx, table: str) -> dict:
    """Every item as {id: item}, paginated and strongly consistent."""
    out: dict = {}
    for page in ctx.client("dynamodb").get_paginator("scan").paginate(
            TableName=table, ConsistentRead=True):
        for item in page["Items"]:
            out[item["id"]["S"]] = item
    return out


def _clear(ctx, table: str) -> int:
    """Delete every item; returns how many remain. Safe on an absent table."""
    from botocore.exceptions import ClientError

    ddb = ctx.client("dynamodb")
    try:
        for item in list(_read_all(ctx, table).values()):
            ddb.delete_item(TableName=table, Key={"id": item["id"], "timestamp": item["timestamp"]})
        return len(_read_all(ctx, table))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return 0  # destroy already removed the table; nothing has leaked
        raise


def _clear_net(ctx, table: str) -> None:
    """The on_cleanup slot for the cleanup phase: same body as `_clear`, surfaced so a leak raises."""
    left = _clear(ctx, table)
    assert left == 0, f"{table} still holds {left} item(s) after the cleanup net"


def _solve(ctx, table: str, attr: str) -> tuple[dict, tuple]:
    """Replay the fixed op sequence; return (what it derived, the ops it fired, in order).

    The derivations stay live: the ids, the total and the per-status tally are computed from the
    pages read at run time, mirroring a jq filter over `Items`.
    """
    ddb = ctx.client("dynamodb")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        """Record each op the FIRST time it is issued, so pagination does not move the sequence."""
        if (service, name) not in fired:
            fired.append((service, name))

    items, scanned, start = [], 0, None
    while True:
        extra = {"ExclusiveStartKey": start} if start else {}
        op("dynamodb", "Scan[FilterExpression=attribute_exists(#a),ConsistentRead=True]")
        page = ddb.scan(TableName=table, FilterExpression="attribute_exists(#a)",
                        ExpressionAttributeNames={"#a": attr}, ConsistentRead=True, **extra)
        items.extend(page["Items"])
        scanned += page["ScannedCount"]
        start = page.get("LastEvaluatedKey")
        if not start:
            break
    values = [i.get(attr, {}).get("S") for i in items]
    return ({"ids": sorted(i["id"]["S"] for i in items), "scanned": scanned, "total": len(items),
             "active": values.count("active"), "inactive": values.count("inactive")},
            tuple(fired))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
