"""e2e-ddb-gsi-scan-and-fetch-record-lifecycle."""

from __future__ import annotations

import contextlib
import sys
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-ddb-gsi-scan-and-fetch-record-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: The subject service only; CloudFormation deploys and destroys the table.
SERVICES = ["dynamodb"]

#: Execution order. The task is read-only, so there is no pre/post-invoke reset phase.
PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ddb-taskmgmt" / "template.json"

#: The stack poll budget, in seconds: a stack create and delete plus five phases do not fit 300 s.
_STACK_DEADLINE_S = 600

#: How long an index may take to reflect a write, in seconds. A GSI is maintained asynchronously.
_INDEX_DEADLINE_S = 180


# ===== seed data =====
# Twenty records; the assertions compare stored bytes against these exactly. CreationTime values
# are distinct epoch-millis so the numeric sort key the indexes declare is observable.

#: The ContentId whose record the task's instruction names, and whose fields its answer reports.
_SEED_TARGET_CONTENT_ID = "CONT012"

#: (ContentId, TaskId, TaskStatus, CreationTime, AssignedTo, Priority, Description)
_SEED_RECORDS = (
    ('CONT001', 'TASK001', 'PENDING', 1700000001000, 'user1@example.com', 'HIGH', 'Initial task 1'),
    ('CONT002', 'TASK002', 'IN_PROGRESS', 1700000002000, 'user2@example.com', 'MEDIUM', 'Initial task 2'),
    ('CONT003', 'TASK003', 'COMPLETED', 1700000003000, 'user3@example.com', 'LOW', 'Content review task'),
    ('CONT004', 'TASK004', 'PENDING', 1700000004000, 'user4@example.com', 'HIGH', 'Security audit task'),
    ('CONT005', 'TASK005', 'IN_PROGRESS', 1700000005000, 'user1@example.com', 'MEDIUM', 'Database optimization'),
    ('CONT006', 'TASK006', 'BLOCKED', 1700000006000, 'user2@example.com', 'HIGH', 'API integration'),
    ('CONT007', 'TASK007', 'PENDING', 1700000007000, 'user3@example.com', 'LOW', 'Documentation update'),
    ('CONT008', 'TASK008', 'IN_PROGRESS', 1700000008000, 'user4@example.com', 'MEDIUM', 'Performance testing'),
    ('CONT009', 'TASK009', 'COMPLETED', 1700000009000, 'user1@example.com', 'HIGH', 'Code review'),
    ('CONT010', 'TASK010', 'PENDING', 1700000010000, 'user2@example.com', 'MEDIUM', 'UI enhancement'),
    ('CONT011', 'TASK011', 'IN_PROGRESS', 1700000011000, 'user3@example.com', 'HIGH', 'Security patch'),
    ('CONT012', 'TASK012', 'BLOCKED', 1700000012000, 'user4@example.com', 'LOW', 'Database backup'),
    ('CONT013', 'TASK013', 'COMPLETED', 1700000013000, 'user1@example.com', 'MEDIUM', 'Load testing'),
    ('CONT014', 'TASK014', 'PENDING', 1700000014000, 'user2@example.com', 'HIGH', 'Feature implementation'),
    ('CONT015', 'TASK015', 'IN_PROGRESS', 1700000015000, 'user3@example.com', 'LOW', 'Bug fixing'),
    ('CONT016', 'TASK016', 'COMPLETED', 1700000016000, 'user4@example.com', 'MEDIUM', 'User acceptance testing'),
    ('CONT017', 'TASK017', 'BLOCKED', 1700000017000, 'user1@example.com', 'HIGH', 'Infrastructure upgrade'),
    ('CONT018', 'TASK018', 'PENDING', 1700000018000, 'user2@example.com', 'LOW', 'Monitoring setup'),
    ('CONT019', 'TASK019', 'IN_PROGRESS', 1700000019000, 'user3@example.com', 'MEDIUM', 'Data migration'),
    ('CONT020', 'TASK020', 'COMPLETED', 1700000020000, 'user4@example.com', 'HIGH', 'Final deployment'),)


def _seed_typed(row) -> dict:
    """One row as a DynamoDB item. Keys are always typed, never bare strings."""
    content_id, task_id, status, created, who, priority, description = row
    return {"ContentId": {"S": content_id}, "TaskId": {"S": task_id},
            "TaskStatus": {"S": status}, "CreationTime": {"N": str(created)},
            "AssignedTo": {"S": who}, "Priority": {"S": priority},
            "Description": {"S": description}}


# ===== solve sequence =====
# A Select=COUNT scan over the whole table, then a partition-key Query for one record, in order.
# The scan is strongly consistent: an eventually consistent scan right after seeding can come back
# short. Each entry is recorded the first time it is issued, so pagination does not change it.

_TRAJ_OPS = (
    ("dynamodb", "Scan[Select=COUNT,ConsistentRead=True]"),
    ("dynamodb", "Query[KeyConditionExpression=ContentId]"),
)

#: Reference only, never executed: the equivalent AWS CLI calls.
_TRAJ_UPSTREAM_ARGV = (
    ("aws", "dynamodb", "scan", "--region", "$REGION", "--table-name", "$TABLE_NAME",
     "--select", "COUNT", "--query", "Count", "--output", "text"),
    ("aws", "dynamodb", "query", "--region", "$REGION", "--table-name", "$TABLE_NAME",
     "--key-condition-expression", "ContentId = :cid",
     "--expression-attribute-values", '{":cid":{"S":"$CONTENT_ID"}}',
     "--query", "Items[0]", "--output", "json"),
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:deploy", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A CloudFormation table with six ACTIVE GSIs holds twenty seeded records in every index.

    A COUNT scan and a key Query return the exact count and record, clearing empties table and
    indexes, and stack deletion releases its resources.
    """
    # Table names are unique per account and region; the record ids are keys inside it and stay fixed.
    table = ctx.unique_name("sim2real-scn-e2egsi-")
    index_names = tuple(sorted({"TaskStatus_CreationTime", "TaskId", "CreationTime",
                                "ContentIdOnly", "AssignedTo_TaskStatus",
                                "Priority_CreationTime"}))

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered first, so it runs last, even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx, table)
        assert est["table"] == table, (
            f"the stack's TableName output is {est['table']!r}, expected {table!r}"
        )
        desc = ctx.client("dynamodb").describe_table(TableName=est["table"])["Table"]
        assert est["arn"] == desc["TableArn"], (
            f"the stack's TableArn output is {est['arn']!r} but DescribeTable reports "
            f"{desc['TableArn']!r}"
        )
        assert desc["KeySchema"] == [{"AttributeName": "ContentId", "KeyType": "HASH"},
                                    {"AttributeName": "TaskId", "KeyType": "RANGE"}], (
            f"the deployed table's key schema is {desc['KeySchema']!r}, expected the composite "
            f"ContentId+TaskId key the carved template declares"
        )
        indexes = {g["IndexName"]: g for g in (desc.get("GlobalSecondaryIndexes") or [])}
        assert tuple(sorted(indexes)) == index_names, (
            f"the deployed table carries indexes {sorted(indexes)!r}, expected all six "
            f"{list(index_names)!r} -- a stack that reached CREATE_COMPLETE with five would pass a "
            f"deploy check and fail the task"
        )
        for name, gsi in sorted(indexes.items()):
            assert gsi["IndexStatus"] == "ACTIVE", (
                f"index {name!r} reports {gsi['IndexStatus']!r} on a CREATE_COMPLETE stack, "
                f"expected ACTIVE: indexes created WITH the table are active with it"
            )
            assert gsi["Projection"] == {"ProjectionType": "ALL"}, (
                f"index {name!r} reports projection {gsi['Projection']!r}, expected "
                f"ProjectionType=ALL with no NonKeyAttributes key"
            )
        assert _count(ctx, est["table"]) == 0, (
            f"the freshly deployed table already holds {_count(ctx, est['table'])!r} items; the "
            f"template seeds nothing, the setup phase does"
        )

    with j.phase("setup"):
        ctx.on_cleanup(lambda: _clear_net(ctx, est["table"]))  # net for phase 4
        written = _seed(ctx, est["table"])
        assert written == len(_SEED_RECORDS), (
            f"setup reported {written!r} records written, expected {len(_SEED_RECORDS)}"
        )
        held = _poll(lambda: _count(ctx, est["table"]),
                     lambda n: n == len(_SEED_RECORDS),
                     description=f"the table holds {len(_SEED_RECORDS)} seeded records")
        assert held == len(_SEED_RECORDS), (
            f"the seeded table holds {held!r} records, expected {len(_SEED_RECORDS)}"
        )
        stored = _read_all(ctx, est["table"])
        want = {(row[0], row[1]): _seed_typed(row) for row in _SEED_RECORDS}
        assert stored == want, (
            f"the seeded state is {stored!r}, expected the estate's exact bytes {want!r} -- both "
            f"derivations below are computed from these"
        )
        for name in index_names:
            drained = _poll(lambda n=name: _index_count(ctx, est["table"], n),
                            lambda got: got == len(_SEED_RECORDS),
                            timeout_s=float(_INDEX_DEADLINE_S),
                            description=f"index {name} holds {len(_SEED_RECORDS)} records")
            assert drained == len(_SEED_RECORDS), (
                f"index {name!r} holds {drained!r} of {len(_SEED_RECORDS)} seeded records; a setup "
                f"that populated the table but not its indexes leaves the task unanswerable"
            )

    with j.phase("solve"):
        answer, fired = _solve(ctx, est["table"], _SEED_TARGET_CONTENT_ID)
        assert fired == _TRAJ_OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_TRAJ_OPS!r}"
        )
        assert answer["count"] == len(_SEED_RECORDS), (
            f"the trajectory counted {answer['count']!r} records, expected {len(_SEED_RECORDS)}"
        )
        target = next(row for row in _SEED_RECORDS if row[0] == _SEED_TARGET_CONTENT_ID)
        assert answer["record"] == _seed_typed(target), (
            f"the fetched record is {answer['record']!r}, expected the seeded "
            f"{_seed_typed(target)!r} -- every attribute, `Description` included"
        )
        # The five fields the task reports, each derived from the bytes just read.
        reported = {"TaskId": answer["record"]["TaskId"]["S"],
                    "Description": answer["record"]["Description"]["S"],
                    "Priority": answer["record"]["Priority"]["S"],
                    "TaskStatus": answer["record"]["TaskStatus"]["S"],
                    "AssignedTo": answer["record"]["AssignedTo"]["S"]}
        expected = {"TaskId": target[1], "Description": target[6], "Priority": target[5],
                    "TaskStatus": target[2], "AssignedTo": target[4]}
        assert reported == expected, (
            f"the trajectory reports {reported!r} for {_SEED_TARGET_CONTENT_ID!r}, expected "
            f"{expected!r}"
        )
        assert answer["scanned_for_record"] == 1, (
            f"the record fetch examined {answer['scanned_for_record']!r} items; a partition-key "
            f"Query reads only its own partition, not the table"
        )

    with j.phase("cleanup"):
        # Deleting the table removes its items anyway; this asserts the clear itself converges,
        # across the table and its indexes.
        assert _clear(ctx, est["table"]) == 0, "cleanup left records in the seeded table"
        assert _read_all(ctx, est["table"]) == {}, (
            f"the table still holds {_read_all(ctx, est['table'])!r} after cleanup"
        )
        for name in index_names:
            emptied = _poll(lambda n=name: _index_count(ctx, est["table"], n),
                            lambda got: got == 0, timeout_s=float(_INDEX_DEADLINE_S),
                            description=f"index {name} emptied")
            assert emptied == 0, (
                f"index {name!r} still holds {emptied!r} records after the table was cleared; a "
                f"clear that leaves index entries leaves the next trial reading phantoms"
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


# ===== plumbing =====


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
    stack = ctx.unique_name("sim2real-scn-e2egsi-stk-")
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
    return {"stack": stack, "table": outs.get("TableName", ""),
            "arn": outs.get("TableArn", ""), "destroy": _delete}


def _count(ctx, table: str) -> int:
    """PAGINATED. A single Select=COUNT scan reports one response page, not the table."""
    total = 0
    for page in ctx.client("dynamodb").get_paginator("scan").paginate(
            TableName=table, Select="COUNT", ConsistentRead=True):
        total += page["Count"]
    return total


def _index_count(ctx, table: str, index: str) -> int:
    total = 0
    for page in ctx.client("dynamodb").get_paginator("scan").paginate(
            TableName=table, IndexName=index, Select="COUNT"):
        total += page["Count"]
    return total


def _read_all(ctx, table: str) -> dict:
    """Every item as {(ContentId, TaskId): item}, paginated and strongly consistent."""
    out: dict = {}
    for page in ctx.client("dynamodb").get_paginator("scan").paginate(
            TableName=table, ConsistentRead=True):
        for item in page["Items"]:
            out[(item["ContentId"]["S"], item["TaskId"]["S"])] = item
    return out


def _seed(ctx, table: str) -> int:
    """BatchWriteItem of the seed records, in batches of 25 (the API maximum)."""
    ddb = ctx.client("dynamodb")
    rows = list(_SEED_RECORDS)
    for start in range(0, len(rows), 25):
        resp = ddb.batch_write_item(RequestItems={table: [
            {"PutRequest": {"Item": _seed_typed(row)}} for row in rows[start:start + 25]]})
        assert resp["UnprocessedItems"] == {}, (
            f"BatchWriteItem left {resp['UnprocessedItems']!r} unprocessed while seeding"
        )
    return len(rows)


def _clear(ctx, table: str) -> int:
    """Delete every item; returns how many remain. Idempotent, and safe on an absent table."""
    from botocore.exceptions import ClientError

    ddb = ctx.client("dynamodb")
    try:
        for key in list(_read_all(ctx, table)):
            ddb.delete_item(TableName=table,
                            Key={"ContentId": {"S": key[0]}, "TaskId": {"S": key[1]}})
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


def _solve(ctx, table: str, content_id: str) -> tuple[dict, tuple]:
    """Run the solve sequence and return (what it derived, the ops it fired, in order).

    The count and the record are derived from the responses; run() asserts on them.
    """
    ddb = ctx.client("dynamodb")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        """Record each op the FIRST time it is issued, so pagination does not move the sequence."""
        if (service, name) not in fired:
            fired.append((service, name))

    count = 0
    start = None
    while True:
        extra = {"ExclusiveStartKey": start} if start else {}
        op("dynamodb", "Scan[Select=COUNT,ConsistentRead=True]")
        page = ddb.scan(TableName=table, Select="COUNT", **extra, ConsistentRead=True)
        count += page["Count"]
        start = page.get("LastEvaluatedKey")
        if not start:
            break

    op("dynamodb", "Query[KeyConditionExpression=ContentId]")
    found = ddb.query(TableName=table, KeyConditionExpression="ContentId = :cid",
                      ExpressionAttributeValues={":cid": {"S": content_id}})
    assert found["Items"], (
        f"the trajectory's Query for ContentId {content_id!r} returned no items; the response was "
        f"{ {k: v for k, v in found.items() if k != 'ResponseMetadata'} !r}"
    )
    return ({"count": count, "record": found["Items"][0],
             "scanned_for_record": found["ScannedCount"]}, tuple(fired))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
