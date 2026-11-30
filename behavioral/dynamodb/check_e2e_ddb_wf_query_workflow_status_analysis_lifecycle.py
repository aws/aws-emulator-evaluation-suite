"""e2e-ddb-wf-query-workflow-status-analysis-lifecycle."""

from __future__ import annotations

import contextlib
import sys
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-ddb-wf-query-workflow-status-analysis-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: The subject service only; CloudFormation is deploy/destroy infrastructure, not under test.
SERVICES = ["dynamodb"]

#: Execution order, entered through `with` blocks in run().
PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ddb-websummary" / "template.json"

#: The stack poll budget, in seconds: a stack create plus delete does not fit 300 s reliably.
_STACK_DEADLINE_S = 600


#: (id, timestamp, workflowId, status)
_SEED_ITEMS = (
    ("web-001", "2024-01-15T10:00:00Z", "wf-alpha", "completed"),
    ("web-002", "2024-01-15T11:30:00Z", "wf-beta", "processing"),
    ("web-003", "2024-01-15T12:45:00Z", "wf-alpha", "completed"),
)


def _seed_typed(row) -> dict:
    """One row as a typed DynamoDB item."""
    item_id, stamp, workflow, status = row
    return {"id": {"S": item_id}, "timestamp": {"S": stamp},
            "workflowId": {"S": workflow}, "status": {"S": status}}


# The fixed solve sequence: one Scan, with the three answers derived client-side. The Scan is
# strongly consistent because an eventually consistent scan right after seeding can miss an item.
_TRAJ_OPS = (
    ("dynamodb", "Scan[ProjectionExpression=id,workflowId,#s,ConsistentRead=True]"),
)

#: The equivalent AWS CLI command; not executed.
_TRAJ_UPSTREAM_ARGV = (
    "aws", "dynamodb", "scan", "--table-name", "$DYNAMODB_TABLE_NAME", "--region", "$REGION",
    "--projection-expression", "id,workflowId,#s",
    "--expression-attribute-names", '{"#s":"status"}',
    "--query", "Items[].[id.S,workflowId.S,status.S]", "--output", "text",
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:deploy", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A CloudFormation stack deploys the table and its WorkflowIndex, seeded items read back exactly,
    one Scan derives the samples, completed count and workflow multiplicity, the table clears, and
    the deleted stack no longer describes its resources.
    """
    # A table name is unique per account and region, so it gets a unique token.
    table = ctx.unique_name("sim2real-scn-e2ewf-")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered first so it runs last, even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx, table)
        assert est["table"] == table, (
            f"the stack's DynamoDBTableName output is {est['table']!r}, expected {table!r}"
        )
        desc = ctx.client("dynamodb").describe_table(TableName=est["table"])["Table"]
        assert desc["KeySchema"] == [{"AttributeName": "id", "KeyType": "HASH"},
                                     {"AttributeName": "timestamp", "KeyType": "RANGE"}], (
            f"the deployed table's key schema is {desc['KeySchema']!r}, expected the composite "
            f"id+timestamp key the carved template declares"
        )
        indexes = {g["IndexName"]: g for g in (desc.get("GlobalSecondaryIndexes") or [])}
        assert sorted(indexes) == ["WorkflowIndex"], (
            f"the deployed table carries indexes {sorted(indexes)!r}, expected exactly "
            f"['WorkflowIndex'] -- a stack that reached CREATE_COMPLETE without the index would "
            f"pass a deploy check and fail the task"
        )
        assert indexes["WorkflowIndex"]["IndexStatus"] == "ACTIVE", (
            f"WorkflowIndex reports {indexes['WorkflowIndex']['IndexStatus']!r} on a "
            f"CREATE_COMPLETE stack, expected ACTIVE"
        )
        assert desc["BillingModeSummary"]["BillingMode"] == "PAY_PER_REQUEST", (
            f"the deployed table reports {desc.get('BillingModeSummary')!r}, expected "
            f"PAY_PER_REQUEST"
        )
        assert _count(ctx, est["table"]) == 0, (
            f"the freshly deployed table already holds {_count(ctx, est['table'])!r} items; the "
            f"template seeds nothing, the setup phase does"
        )

    with j.phase("setup"):
        ctx.on_cleanup(lambda: _clear_net(ctx, est["table"]))  # net for phase 4
        written = _seed(ctx, est["table"])
        assert written == len(_SEED_ITEMS), (
            f"setup reported {written!r} items written, expected {len(_SEED_ITEMS)}"
        )
        held = _poll(lambda: _count(ctx, est["table"]),
                     lambda n: n == len(_SEED_ITEMS),
                     description=f"the table holds {len(_SEED_ITEMS)} seeded items")
        assert held == len(_SEED_ITEMS), (
            f"the seeded table holds {held!r} items, expected {len(_SEED_ITEMS)}"
        )
        stored = _read_all(ctx, est["table"])
        want = {(row[0], row[1]): _seed_typed(row) for row in _SEED_ITEMS}
        assert stored == want, (
            f"the seeded state is {stored!r}, expected the estate's exact bytes {want!r} -- every "
            f"derivation below is computed from these"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, est["table"])
        assert fired == _TRAJ_OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_TRAJ_OPS!r}"
        )
        expected_samples = sorted((row[0], row[2], row[3]) for row in _SEED_ITEMS)
        assert answer["samples"] == expected_samples, (
            f"the sample records derived from the scan are {answer['samples']!r}, expected "
            f"{expected_samples!r}"
        )
        expected_completed = sum(1 for row in _SEED_ITEMS if row[3] == "completed")
        assert answer["completed"] == expected_completed, (
            f"the trajectory counted {answer['completed']!r} completed records, expected "
            f"{expected_completed} out of {len(_SEED_ITEMS)} scanned"
        )
        assert answer["scanned"] == len(_SEED_ITEMS), (
            f"the trajectory examined {answer['scanned']!r} records, expected {len(_SEED_ITEMS)}: "
            f"the count is over the WHOLE table with the match derived client-side"
        )
        expected_workflows: dict = {}
        for row in _SEED_ITEMS:
            expected_workflows[row[2]] = expected_workflows.get(row[2], 0) + 1
        assert answer["workflows"] == expected_workflows, (
            f"the workflow multiplicity derived from the scan is {answer['workflows']!r}, expected "
            f"{expected_workflows!r}"
        )
        assert answer["projected_keys"] == {"id", "workflowId", "status"}, (
            f"the projected records carry {sorted(answer['projected_keys'])!r}; the trajectory's "
            f"ProjectionExpression names three attributes and the sort key must be withheld"
        )

    with j.phase("cleanup"):
        # Table deletion removes items anyway; this grades that a per-trial clear converges.
        assert _clear(ctx, est["table"]) == 0, "cleanup left items in the seeded table"
        assert _read_all(ctx, est["table"]) == {}, (
            f"the table still holds {_read_all(ctx, est['table'])!r} after cleanup"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # CloudFormation's own guarantee, by stack NAME, never the data service's.
        code, msg = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {code!r}) -- the delete did not release them"
        )
        expected = f"Stack with id {est['stack']} does not exist"
        assert msg == expected, f"expected message {expected!r}, got {msg!r}"
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution: failures are re-raised with the phase name prefixed to the message,
    keeping an AssertionError an AssertionError."""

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
        """Print the per-phase log; called from on_cleanup so it also prints after a timeout."""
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
    """The error (code, message) fn() raises; a success fails the check."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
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
    """Apply the template, registering the delete before the create, and return its outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-e2ewf-stk-")
    state = {"deleted": None}

    def _delete() -> int:
        """Delete the stack once; later calls return the first result."""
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
        """Cleanup wrapper: tolerates an already-absent stack, raises if the delete fails."""
        try:
            rc = _delete()
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"stack {stack} delete raised {type(exc).__name__}: {exc}"
                ) from exc
            return
        if rc != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # before the create, so a run killed mid-apply still deletes it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "TableName", "ParameterValue": table}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    # Poll for ANY terminal state, then assert on success: waiting only for CREATE_COMPLETE spends
    # the whole budget hiding the status that explains a failure.
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "table": outs.get("DynamoDBTableName", ""), "destroy": _delete}


def _count(ctx, table: str) -> int:
    """Item count over all pages; a Select=COUNT scan counts one page at a time."""
    total = 0
    for page in ctx.client("dynamodb").get_paginator("scan").paginate(
            TableName=table, Select="COUNT", ConsistentRead=True):
        total += page["Count"]
    return total


def _read_all(ctx, table: str) -> dict:
    """Every item as {(id, timestamp): item}, paginated and strongly consistent."""
    out: dict = {}
    for page in ctx.client("dynamodb").get_paginator("scan").paginate(
            TableName=table, ConsistentRead=True):
        for item in page["Items"]:
            out[(item["id"]["S"], item["timestamp"]["S"])] = item
    return out


def _seed(ctx, table: str) -> int:
    """Seed the table with one BatchWriteItem of _SEED_ITEMS."""
    resp = ctx.client("dynamodb").batch_write_item(RequestItems={table: [
        {"PutRequest": {"Item": _seed_typed(row)}} for row in _SEED_ITEMS]})
    assert resp["UnprocessedItems"] == {}, (
        f"BatchWriteItem left {resp['UnprocessedItems']!r} unprocessed while seeding"
    )
    return len(_SEED_ITEMS)


def _clear(ctx, table: str) -> int:
    """Delete every item; returns how many remain. Idempotent, and safe on an absent table."""
    from botocore.exceptions import ClientError

    ddb = ctx.client("dynamodb")
    try:
        for key in list(_read_all(ctx, table)):
            ddb.delete_item(TableName=table,
                            Key={"id": {"S": key[0]}, "timestamp": {"S": key[1]}})
        return len(_read_all(ctx, table))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return 0  # phase 5 already removed the table; nothing has leaked
        raise


def _clear_net(ctx, table: str) -> None:
    """Cleanup wrapper for the cleanup phase: tolerates an absent table, raises if items remain."""
    try:
        left = _clear(ctx, table)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("ResourceNotFoundException",):
            raise RuntimeError(
                f"could not clear {table}: {type(exc).__name__}: {exc}"
            ) from exc
        return
    if left:
        raise RuntimeError(f"{table} still holds {left} item(s) after the cleanup net")


def _solve(ctx, table: str) -> tuple[dict, tuple]:
    """Run the fixed solve sequence and return (what it derived, the ops it fired).

    The answers are computed from the items read at run time and asserted in run().
    """
    ddb = ctx.client("dynamodb")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        """Record each op the first time it is issued, so pagination does not change the sequence."""
        if (service, name) not in fired:
            fired.append((service, name))

    rows: list[dict] = []
    scanned = 0
    start = None
    while True:
        extra = {"ExclusiveStartKey": start} if start else {}
        op("dynamodb", "Scan[ProjectionExpression=id,workflowId,#s,ConsistentRead=True]")
        page = ddb.scan(TableName=table, ProjectionExpression="id,workflowId,#s",
                        ExpressionAttributeNames={"#s": "status"}, **extra, ConsistentRead=True)
        rows.extend(page["Items"])
        scanned += page["ScannedCount"]
        start = page.get("LastEvaluatedKey")
        if not start:
            break

    projected_keys: set = set()
    for row in rows:
        projected_keys |= set(row)
    workflows: dict = {}
    for row in rows:
        workflows[row["workflowId"]["S"]] = workflows.get(row["workflowId"]["S"], 0) + 1
    answer = {
        "samples": sorted((r["id"]["S"], r["workflowId"]["S"], r["status"]["S"]) for r in rows),
        "completed": sum(1 for r in rows if r["status"]["S"] == "completed"),
        "scanned": scanned,
        "workflows": workflows,
        "projected_keys": projected_keys,
    }
    return answer, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
