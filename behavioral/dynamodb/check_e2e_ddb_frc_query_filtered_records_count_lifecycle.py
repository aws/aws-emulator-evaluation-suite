"""e2e-ddb-frc-query-filtered-records-count-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-ddb-frc-query-filtered-records-count-lifecycle"

#: Needs the deployments/ sibling: the stack is deployed and destroyed around the DynamoDB solve.
GROUP = "deploy-e2e-lifecycle"

#: The subject service only; CloudFormation deploys and destroys the table.
SERVICES = ["dynamodb"]

#: Execution order. The template carries no custom resource, so `setup` seeds the three records and
#: derives the filtered count directly rather than through a Lambda-backed resource this check does
#: not ship.
PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ddb-frc-records" / "template.json"

#: The stack poll budget, in seconds (>300 s, which lifts the suite wrapper past its default).
_STACK_DEADLINE_S = 600


# ===== inlined estate: seed =====
# The items one BatchWriteItem writes before the assertions run.
_SEED_ITEMS = (
    {"id": {"S": "item1"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1640995200"}},
    {"id": {"S": "item2"}, "tag": {"S": ""}, "ResolvedAt": {"N": "1672531200"}},
    {"id": {"S": "item3"}, "tag": {"S": "active"}, "ResolvedAt": {"N": "0"}},
)


class _Trajectory:
    """The one-operation solve sequence: a strongly consistent Select=COUNT Scan with the predicate.

    ConsistentRead=True because an eventually consistent scan run straight after seeding may
    legitimately come back short. The count is never frozen: it is summed at run time from the
    pages the scan returns, and the expectation is derived from the seed bytes in Python.
    """

    FILTER = "tag = :empty_tag AND ResolvedAt > :zero"
    VALUES = {":empty_tag": {"S": ""}, ":zero": {"N": "0"}}
    OPS = (("dynamodb", "Scan[Select=COUNT,FilterExpression=tag = :empty_tag AND ResolvedAt > :zero,"
                        "ConsistentRead=True]"),)

    #: Reference only, never executed: the equivalent AWS CLI call. The replay always runs in
    #: ctx.region regardless of the $REGION written here.
    UPSTREAM_ARGV = (
        ("aws", "dynamodb", "scan", "--table-name", "$TABLE_NAME", "--region", "$REGION",
         "--filter-expression", "tag = :empty_tag AND ResolvedAt > :zero",
         "--expression-attribute-values", '{":empty_tag":{"S":""},":zero":{"N":"0"}}',
         "--select", "COUNT", "--query", "Count", "--output", "text"),
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:deploy", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A CloudFormation-deployed table, seeded directly since the template carries no custom
    resource, proves its own filtered count: a Select=COUNT scan derives the same count the seed
    bytes do, and cleanup plus stack deletion leave nothing behind.
    """
    table = ctx.unique_name("sim2real-ddbfrc-e2e-")
    want = sum(1 for i in _SEED_ITEMS if i["tag"]["S"] == "" and int(i["ResolvedAt"]["N"]) > 0)

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx, table)
        assert est["table"] == table, f"the stack's TableName output is {est['table']!r}, expected {table!r}"
        desc = ctx.client("dynamodb").describe_table(TableName=table)["Table"]
        assert est["arn"] == desc["TableArn"], (
            f"the stack's TableArn output is {est['arn']!r}, DescribeTable reports {desc['TableArn']!r}"
        )
        assert desc["KeySchema"] == [{"AttributeName": "id", "KeyType": "HASH"}], (
            f"the deployed key schema is {desc['KeySchema']!r}, expected id HASH"
        )
        assert desc.get("BillingModeSummary", {}).get("BillingMode") == "PAY_PER_REQUEST", (
            f"BillingModeSummary is {desc.get('BillingModeSummary')!r}, expected PAY_PER_REQUEST"
        )
        held = _read_all(ctx, table)
        assert held == {}, f"the freshly deployed table already holds {sorted(held)!r}"

    with j.phase("setup"):
        ctx.on_cleanup(lambda: _clear_net(ctx, table))  # net for the cleanup phase
        ddb = ctx.client("dynamodb")
        resp = ddb.batch_write_item(
            RequestItems={table: [{"PutRequest": {"Item": i}} for i in _SEED_ITEMS]})
        assert resp["UnprocessedItems"] == {}, (
            f"BatchWriteItem left {resp['UnprocessedItems']!r} unprocessed while seeding"
        )
        stored = _read_all(ctx, table)
        seeded = {i["id"]["S"]: i for i in _SEED_ITEMS}
        assert stored == seeded, (
            f"the seeded state is {stored!r}, expected the estate's exact bytes {seeded!r}"
        )
        # The same filter, read independently of the trajectory below, on the freshly seeded table.
        record_count = _count(ddb, table)
        assert record_count == want, (
            f"the estate's CountQuery reports RecordCount {record_count!r}, the seed derives {want}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, table)
        # The op sequence itself is graded, not only the answer it derives.
        assert fired == _Trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}"
        )
        assert answer["count"] == want == record_count, (
            f"the trajectory counts {answer['count']!r}; the seed derives {want} and the estate "
            f"exported {record_count!r}"
        )
        assert answer["scanned"] == len(_SEED_ITEMS), (
            f"the trajectory examined {answer['scanned']!r} items, expected all {len(_SEED_ITEMS)}"
        )
        assert answer["items_returned"] is False, "a Select=COUNT page of the trajectory carried Items"

    with j.phase("cleanup"):
        # Cosmetic: a DynamoDB table is deleted with its items, so destroy does not depend on this.
        # Graded because a re-run of this check still expects to find an empty table.
        assert _clear(ctx, table) == 0, "cleanup left items in the seeded table"
        left = _read_all(ctx, table)
        assert left == {}, f"the table still holds {sorted(left)!r} after cleanup"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # CloudFormation's own guarantee, by stack NAME, never the data service's.
        code, message = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {code!r}: {message!r})"
        )
        expected = f"Stack with id {est['stack']} does not exist"
        assert message == expected, f"expected message {expected!r}, got {message!r}"
        # A real second DeleteStack by the same NAME, not a cached Python result: CloudFormation's
        # own idempotent-delete guarantee, proved by an independent read afterward.
        ctx.client("cloudformation").delete_stack(StackName=est["stack"])
        assert _stack_status(ctx, est["stack"]) == "GONE", (
            f"a second DeleteStack on the already-deleted stack {est['stack']!r} must stay a no-op"
        )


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


def _absent_error(fn) -> tuple:
    """The error (code, message) fn() raises; a success fails the check -- for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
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
    """Apply the carved template; register the delete before the create and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-ddbfrc-e2e-stk-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent by state, not structure, so the cleanup net below stays a real destroy."""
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
        """The on_cleanup slot: same body, and it raises on a leak so the runner records it."""
        if _delete() != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # before the create: a check killed mid-apply otherwise strands it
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
            "destroy": _delete}


def _read_all(ctx, table: str) -> dict:
    """Every item as {id: item}, paginated and strongly consistent."""
    out: dict = {}
    for page in ctx.client("dynamodb").get_paginator("scan").paginate(
            TableName=table, ConsistentRead=True):
        for item in page["Items"]:
            out[item["id"]["S"]] = item
    return out


def _count(ddb, table: str) -> int:
    """The stack's CountQuery, paginated: Count is per page, so a bare ["Count"] can under-count."""
    total, start = 0, None
    while True:
        extra = {"ExclusiveStartKey": start} if start else {}
        page = ddb.scan(TableName=table, FilterExpression=_Trajectory.FILTER,
                        ExpressionAttributeValues=_Trajectory.VALUES, Select="COUNT",
                        ConsistentRead=True, **extra)
        total += page["Count"]
        start = page.get("LastEvaluatedKey")
        if not start:
            return total


def _clear(ctx, table: str) -> int:
    """Delete every item; returns how many remain. Safe on an absent table."""
    from botocore.exceptions import ClientError

    ddb = ctx.client("dynamodb")
    try:
        for item in list(_read_all(ctx, table).values()):
            ddb.delete_item(TableName=table, Key={"id": item["id"]})
        return len(_read_all(ctx, table))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return 0  # destroy already removed the table; nothing has leaked
        raise


def _clear_net(ctx, table: str) -> None:
    """The on_cleanup slot for the cleanup phase: same body, and it RAISES on a leftover."""
    left = _clear(ctx, table)
    if left:
        raise AssertionError(f"{table} still holds {left} item(s) after the cleanup net")


def _solve(ctx, table: str) -> tuple[dict, tuple]:
    """Replay the fixed solve sequence; return (what it derived, the ops it fired, in order).

    The count stays live: it is summed from the pages read at run time, the same way the AWS CLI's
    `--query Count` applies over every page it auto-paginates.
    """
    ddb = ctx.client("dynamodb")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        """Record each op the FIRST time it is issued, so pagination does not move the sequence."""
        if (service, name) not in fired:
            fired.append((service, name))

    count, scanned, returned, start = 0, 0, False, None
    while True:
        extra = {"ExclusiveStartKey": start} if start else {}
        op("dynamodb", "Scan[Select=COUNT,FilterExpression=tag = :empty_tag AND ResolvedAt > :zero,"
                       "ConsistentRead=True]")
        page = ddb.scan(TableName=table, FilterExpression=_Trajectory.FILTER,
                        ExpressionAttributeValues=_Trajectory.VALUES, Select="COUNT",
                        ConsistentRead=True, **extra)
        count += page["Count"]
        scanned += page["ScannedCount"]
        returned = returned or "Items" in page
        start = page.get("LastEvaluatedKey")
        if not start:
            break
    return {"count": count, "scanned": scanned, "items_returned": returned}, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
