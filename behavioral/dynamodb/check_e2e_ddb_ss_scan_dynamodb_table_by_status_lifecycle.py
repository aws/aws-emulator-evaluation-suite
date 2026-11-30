"""e2e-ddb-ss-scan-dynamodb-table-by-status-lifecycle."""

from __future__ import annotations

import contextlib
import sys
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-ddb-ss-scan-dynamodb-table-by-status-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: The subject service only; CloudFormation deploys and destroys the table.
SERVICES = ["dynamodb"]

#: Execution order. The task is read-only, so there is no pre/post-invoke reset phase.
PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ddb-statusscan" / "template.json"

#: The stack poll budget, in seconds.
_STACK_DEADLINE_S = 600


# ===== seed data =====
# The count and the status set the check expects are derived from these rows.

#: (id, timestamp, status, category, score, name, email)
_SEED_ROWS = (
    ("user-001", "1700000000", "active", "premium", "95", "John Doe", "john@example.com"),
    ("user-002", "1700000001", "inactive", "basic", "67", "Jane Smith", "jane@example.com"),
    ("user-003", "1700000002", "pending", "standard", "78", "Bob Wilson", "bob@example.com"),
    ("user-004", "1700000003", "suspended", "basic", "45", "Alice Brown", "alice@example.com"),
    ("user-005", "1700000004", "active", "premium", "92", "Charlie Davis", "charlie@example.com"),
)


def _seed_typed(row) -> dict:
    """One row as a typed item: timestamp and score are N."""
    rid, stamp, status, category, score, name, email = row
    return {"id": {"S": rid}, "timestamp": {"N": stamp}, "status": {"S": status},
            "category": {"S": category}, "score": {"N": score}, "name": {"S": name},
            "email": {"S": email}}


# ===== solve sequence =====
# A Select=COUNT scan, then a status-only projected scan de-duplicated client-side. Both are
# strongly consistent: an eventually consistent scan right after seeding can come back short.
# Each entry is recorded the first time it is issued, so pagination does not change it.
_TRAJ_OPS = (
    ("dynamodb", "Scan[Select=COUNT,ConsistentRead=True]"),
    ("dynamodb", "Scan[ProjectionExpression=#s,ConsistentRead=True]"),
)

#: Reference only, never executed: the equivalent AWS CLI calls.
_TRAJ_UPSTREAM_ARGV = (
    ("aws", "dynamodb", "scan", "--region", "$REGION", "--table-name", "$TABLE_NAME",
     "--select", "COUNT", "--query", "Count", "--output", "text"),
    ("aws", "dynamodb", "scan", "--region", "$REGION", "--table-name", "$TABLE_NAME",
     "--projection-expression", "#s", "--expression-attribute-names", '{"#s":"status"}',
     "--query", "Items[].status.S", "--output", "text"),
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:deploy", "concern:e2e", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A CloudFormation table with a numeric sort key stores five seeded records byte-for-byte.

    A COUNT scan and a status-projected scan derive the exact count and status set, clearing
    empties the table, and stack deletion releases its resources.
    """
    # Table names are unique per account and region; the seeded ids are keys inside it and stay fixed.
    table = ctx.unique_name("sim2real-scn-e2ess-")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered first, so it runs last, even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx, table)
        assert est["table"] == table, (
            f"the stack's TableName output is {est['table']!r}, expected {table!r}"
        )
        desc = ctx.client("dynamodb").describe_table(TableName=est["table"])["Table"]
        assert desc["KeySchema"] == [{"AttributeName": "id", "KeyType": "HASH"},
                                     {"AttributeName": "timestamp", "KeyType": "RANGE"}], (
            f"the deployed table's key schema is {desc['KeySchema']!r}, expected id+timestamp"
        )
        defs = sorted((d["AttributeName"], d["AttributeType"]) for d in desc["AttributeDefinitions"])
        assert defs == [("id", "S"), ("timestamp", "N")], (
            f"the deployed table defines {defs!r}, expected id:S and timestamp:N -- the seed's "
            f"numeric timestamps cannot be written under a string sort key"
        )
        assert desc["BillingModeSummary"]["BillingMode"] == "PAY_PER_REQUEST", (
            f"the deployed table reports {desc.get('BillingModeSummary')!r}, expected PAY_PER_REQUEST"
        )
        assert _count(ctx, est["table"]) == 0, (
            f"the freshly deployed table already holds {_count(ctx, est['table'])!r} items; the "
            f"template seeds nothing, the setup phase does"
        )

    with j.phase("setup"):
        ctx.on_cleanup(lambda: _clear_net(ctx, est["table"]))  # net for phase 4
        written = _seed(ctx, est["table"])
        assert written == len(_SEED_ROWS), (
            f"setup reported {written!r} items written, expected {len(_SEED_ROWS)}"
        )
        stored = _read_all(ctx, est["table"])
        want = {(row[0], row[1]): _seed_typed(row) for row in _SEED_ROWS}
        assert stored == want, (
            f"the seeded state is {stored!r}, expected the estate's exact bytes {want!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, est["table"])
        assert fired == _TRAJ_OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_TRAJ_OPS!r}"
        )
        assert answer["count"] == len(_SEED_ROWS), (
            f"the COUNT scan reported {answer['count']!r} records, expected {len(_SEED_ROWS)}"
        )
        assert answer["has_items_key"] is False, (
            "the Select=COUNT scan returned an Items key; a count-only scan must not"
        )
        expected_statuses = sorted({row[2] for row in _SEED_ROWS})
        assert answer["statuses"] == expected_statuses, (
            f"the distinct statuses derived from the projected scan are {answer['statuses']!r}, "
            f"expected {expected_statuses!r}"
        )
        assert answer["status_values"] == len(_SEED_ROWS), (
            f"the projected scan yielded {answer['status_values']!r} status values, expected one "
            f"per record ({len(_SEED_ROWS)})"
        )
        assert answer["projected_keys"] == {"status"}, (
            f"the projected records carry {sorted(answer['projected_keys'])!r}; a #s projection "
            f"must withhold every other attribute"
        )

    with j.phase("cleanup"):
        # Deleting the table removes its items anyway; this asserts the clear itself converges.
        assert _clear(ctx, est["table"]) == 0, "cleanup left items in the seeded table"
        assert _read_all(ctx, est["table"]) == {}, (
            f"the table still holds {_read_all(ctx, est['table'])!r} after cleanup"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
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


# ===== helpers (self-contained) =====


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Names the failing phase in the exception message, keeping AssertionError as AssertionError."""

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
        """Printed from on_cleanup, so the phase log survives a timeout."""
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
    """The error (code, message) fn() raises; a success fails the check -- for asserting an ABSENCE."""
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
    """Create the stack, registering its delete before the create, and return its outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-e2ess-stk-")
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
        """Cleanup backstop for the stack: raises if it was not deleted."""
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

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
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
    return {"stack": stack, "table": outs.get("TableName", ""), "destroy": _delete}


def _count(ctx, table: str) -> int:
    """PAGINATED. A single Select=COUNT scan reports one response page, not the table."""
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
            out[(item["id"]["S"], item["timestamp"]["N"])] = item
    return out


def _seed(ctx, table: str) -> int:
    """One BatchWriteItem of the seed rows."""
    resp = ctx.client("dynamodb").batch_write_item(RequestItems={table: [
        {"PutRequest": {"Item": _seed_typed(row)}} for row in _SEED_ROWS]})
    assert resp["UnprocessedItems"] == {}, (
        f"BatchWriteItem left {resp['UnprocessedItems']!r} unprocessed while seeding"
    )
    return len(_SEED_ROWS)


def _clear(ctx, table: str) -> int:
    """Delete every item; returns how many remain. Idempotent, and safe on an absent table."""
    from botocore.exceptions import ClientError

    ddb = ctx.client("dynamodb")
    try:
        for key in list(_read_all(ctx, table)):
            ddb.delete_item(TableName=table,
                            Key={"id": {"S": key[0]}, "timestamp": {"N": key[1]}})
        return len(_read_all(ctx, table))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return 0  # phase 5 already removed the table; nothing has leaked
        raise


def _clear_net(ctx, table: str) -> None:
    """Cleanup backstop for the clear: raises if items remain."""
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
    """Run the solve sequence and return (what it derived, the ops it fired).

    The derivations come from the responses; run() asserts on them.
    """
    ddb = ctx.client("dynamodb")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        """Record each op the FIRST time it is issued, so pagination does not move the sequence."""
        if (service, name) not in fired:
            fired.append((service, name))

    count, has_items_key, start = 0, False, None
    while True:
        extra = {"ExclusiveStartKey": start} if start else {}
        op("dynamodb", "Scan[Select=COUNT,ConsistentRead=True]")
        page = ddb.scan(TableName=table, Select="COUNT", ConsistentRead=True, **extra)
        count += page["Count"]
        has_items_key = has_items_key or "Items" in page
        start = page.get("LastEvaluatedKey")
        if not start:
            break

    rows: list[dict] = []
    start = None
    while True:
        extra = {"ExclusiveStartKey": start} if start else {}
        op("dynamodb", "Scan[ProjectionExpression=#s,ConsistentRead=True]")
        page = ddb.scan(TableName=table, ProjectionExpression="#s",
                        ExpressionAttributeNames={"#s": "status"}, ConsistentRead=True, **extra)
        rows.extend(page["Items"])
        start = page.get("LastEvaluatedKey")
        if not start:
            break

    projected_keys: set = set()
    for row in rows:
        projected_keys |= set(row)
    values = [r["status"]["S"] for r in rows if "status" in r]
    answer = {
        "count": count,
        "has_items_key": has_items_key,
        "statuses": sorted(set(values)),
        "status_values": len(values),
        "projected_keys": projected_keys,
    }
    return answer, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
