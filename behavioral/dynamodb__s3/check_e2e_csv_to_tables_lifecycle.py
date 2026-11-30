"""e2e-csv-to-tables-lifecycle."""

from __future__ import annotations

import contextlib
import csv
import io
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-csv-to-tables-lifecycle"

GROUP = "deploy-e2e-lifecycle"

SERVICES = ["dynamodb", "s3"]

#: Execution order, as a literal a gate can `ast.literal_eval` — deliberately NOT a dispatch table.
#: A data-dispatched phase list spells its work `PHASE_FNS[p](ctx)`, whose callee is an ast.Subscript;
#: gate_scenario._callee returns "" for that, so _trace never expands it, _deploy_events finds no
#: apply, and S6's destroy-before-apply rule silently stops firing on the check that most needs it.
PHASES = ("deploy", "setup", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "cfn-csv-source" / "template.json"

# ===== inlined estate: seed =====
# The 5 CSV objects the stack's bucket-deployment custom resource would have uploaded.
#
# Content copied verbatim rather than re-typed: the assertions below compare a table's item count
# against its CSV's row count, so a re-typed file would silently weaken that comparison.

_SEED_CSV_FILES: dict[str, str] = {
    "orders.csv": (
        "order_id,customer_id,order_date,total_amount,status\n"
        "ORD001,CUST001,2024-01-15,199.99,completed\n"
        "ORD002,CUST002,2024-01-16,349.50,processing\n"
        "ORD003,CUST001,2024-01-17,89.99,completed\n"
        "ORD004,CUST003,2024-01-17,459.98,pending\n"
        "ORD005,CUST002,2024-01-18,129.99,completed"
    ),
    "products.csv": (
        "product_id,name,category,price,stock,description\n"
        "PROD001,Gaming Laptop,Electronics,1299.99,10,High-performance gaming laptop\n"
        "PROD002,Wireless Mouse,Electronics,29.99,50,Ergonomic wireless mouse\n"
        "PROD003,Coffee Maker,Appliances,79.99,25,Programmable coffee maker\n"
        "PROD004,Running Shoes,Sports,89.99,30,Professional running shoes\n"
        "PROD005,Backpack,Accessories,49.99,40,Water-resistant backpack"
    ),
    "customers.csv": (
        "customer_id,email,name,address,phone\n"
        "CUST001,john.doe@example.com,John Doe,123 Main St,555-0101\n"
        "CUST002,jane.smith@example.com,Jane Smith,456 Oak Ave,555-0102\n"
        "CUST003,bob.wilson@example.com,Bob Wilson,789 Pine Rd,555-0103\n"
        "CUST004,alice.brown@example.com,Alice Brown,321 Elm St,555-0104\n"
        "CUST005,charlie.davis@example.com,Charlie Davis,654 Maple Dr,555-0105"
    ),
    "order_items.csv": (
        "order_id,product_id,quantity,price\n"
        "ORD001,PROD002,2,29.99\n"
        "ORD001,PROD005,1,49.99\n"
        "ORD002,PROD001,1,1299.99\n"
        "ORD003,PROD003,1,79.99\n"
        "ORD004,PROD004,2,89.99\n"
        "ORD005,PROD002,1,29.99"
    ),
    "inventory.csv": (
        "product_id,warehouse_id,quantity,location\n"
        "PROD001,WH001,5,Section A1\n"
        "PROD001,WH002,5,Section B2\n"
        "PROD002,WH001,25,Section A2\n"
        "PROD002,WH002,25,Section B3\n"
        "PROD003,WH001,15,Section A3\n"
        "PROD003,WH002,10,Section B4\n"
        "PROD004,WH001,20,Section A4\n"
        "PROD004,WH002,10,Section B5\n"
        "PROD005,WH001,20,Section A5\n"
        "PROD005,WH002,20,Section B6"
    ),
}

#: rows per file, excluding the header — the item count each loaded table is checked against.
_SEED_ROWS = {k: len(v.splitlines()) - 1 for k, v in _SEED_CSV_FILES.items()}


# ===== inlined estate: trajectory =====
# The FROZEN sequence of SDK calls a correct solution makes against the seeded estate, pinned here
# after being verified against real AWS: a live agent is non-deterministic, so it cannot be an oracle.
#
# Recorded as SDK operations rather than CLI argv. Argv would freeze the toolchain too: the same
# `aws dynamodb create-table` emits different bytes across CLI versions, so an argv-pinned outcome
# would move. The argv is kept below as provenance, executed by nobody; CLI-specific behaviour is a
# real but separate fidelity surface and belongs in behavioral/cli_workflows/.
#
# The trajectory is DATA, but the derivation it encodes is deliberately NOT frozen: which column
# becomes the hash key is computed from the CSV at run time (see _solve). Freezing the derived value
# would turn a derivation test into a constant, and the check would then pass even against an emulator
# whose GetObject returned the wrong bytes.

#: Ordered SDK ops the trajectory issues. The check asserts this sequence is sufficient AND that
#: nothing outside it was needed.
_TRAJ_OPS = (
    ("s3", "ListObjectsV2"),      # discover the CSVs
    ("s3", "GetObject"),          # per file: read to derive the schema
    ("dynamodb", "CreateTable"),  # per file: composite key + one GSI
    ("dynamodb", "DescribeTable"),  # per file: poll to ACTIVE
    ("dynamodb", "BatchWriteItem"),  # per file: load the rows
)

#: Provenance only, never executed.
_TRAJ_ARGV = (
    "aws s3api list-objects-v2 --bucket $DDB_SOURCE_BUCKET",
    "aws s3api get-object --bucket $DDB_SOURCE_BUCKET --key <key> /dev/stdout",
    "aws dynamodb create-table --table-name <stem> --billing-mode PAY_PER_REQUEST ...",
    "aws dynamodb wait table-exists --table-name <stem>",
    "aws dynamodb batch-write-item --request-items ...",
)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:deploy", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """Deploy, seed, reset, solve and destroy compose into one claim: that the reset converges twice,
    the pinned trajectory still solves against it, and teardown is actually observable — no single
    one of those phases could show any of that alone.
    """
    # Each table's name derives from its CSV's stem, so the seeded KEYS must carry the run token: an
    # unprefixed `orders` table is a global name in a shared account -- it collides with a concurrent
    # run and is invisible to any cleanup keyed on the `sim2real-` prefix. Prefixing the key preserves
    # the derivation under test (stem -> table name) while keeping the name unique.
    tok = ctx.unique_name("sim2real-scn-e2e-")
    files = {f"{tok}-{k}": v for k, v in _SEED_CSV_FILES.items()}
    rows_by_table = {f"{tok}-{k}"[: -len(".csv")]: v for k, v in _SEED_ROWS.items()}

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        assert est["bucket"], f"stack produced no CsvBucketName output: {est!r}"
        loc = ctx.client("s3").get_bucket_location(Bucket=est["bucket"])
        # GetBucketLocation returns an empty LocationConstraint for us-east-1 specifically -- that is
        # the API's own encoding for that one region, not an assumption of where this runs.
        got = loc.get("LocationConstraint") or "us-east-1"
        assert got == ctx.region, f"bucket is in {got!r}, expected {ctx.region!r}"

    with j.phase("setup"):
        # The source stack's bucket-deployment custom resource (a Lambda plus a bootstrap asset not
        # present here) would have uploaded these objects; this phase reproduces that effect directly.
        seeded = _seed(ctx, est["bucket"], files)
        ctx.on_cleanup(lambda: _empty(ctx, est["bucket"]))  # net for phase 6
        assert seeded == sorted(files), (
            f"setup uploaded {seeded!r}, expected {sorted(files)!r}"
        )
        listed = _list_keys(ctx, est["bucket"])
        assert listed == sorted(files), (
            f"the bucket lists {listed!r} after seeding, expected {sorted(files)!r}"
        )

    with j.phase("pre_invoke"):
        # The reset clears and re-seeds. Run it TWICE and require the two to agree: a reset that is
        # not idempotent is a per-trial state leak, and a failed run is simply reset and rerun.
        first = _reset(ctx, est["bucket"], files)
        second = _reset(ctx, est["bucket"], files)
        assert second == first, f"reset is not idempotent: {second!r} != {first!r}"
        assert second == sorted(files), (
            f"reset converged to {second!r}, not the seeded set"
        )

    with j.phase("solve"):
        made = _Tables(ctx)
        ctx.on_cleanup(made.drop_all)  # net for phase 5, registered BEFORE anything is created
        answer, fired = _solve(ctx, est["bucket"], made)
        # The pinned trajectory is GRADED, not decorative: this sequence was sufficient and nothing
        # outside it was needed. Recording the ops as they fire is what makes that claim falsifiable.
        assert fired == _TRAJ_OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_TRAJ_OPS!r}"
        )
        assert sorted(answer) == sorted(rows_by_table), (
            f"the trajectory created {sorted(answer)!r}, expected one table per CSV"
        )
        for name, rows in rows_by_table.items():
            desc = ctx.client("dynamodb").describe_table(TableName=name)["Table"]
            kinds = [k["KeyType"] for k in desc["KeySchema"]]
            assert kinds == ["HASH", "RANGE"], f"{name} has key types {kinds!r}, expected HASH+RANGE"
            gsis = [g["IndexName"] for g in desc.get("GlobalSecondaryIndexes") or []]
            assert len(gsis) == 1, f"{name} carries GSIs {gsis!r}, expected exactly one"
            count = _poll(
                lambda n=name: ctx.client("dynamodb").scan(TableName=n, Select="COUNT")["Count"],
                lambda c, want=rows: c == want,
                description=f"{name} holds {rows} items",
            )
            assert count == rows, f"{name} holds {count} items, its CSV has {rows} rows"

    with j.phase("post_invoke"):
        # Deletes the tables the solve phase created, so the next trial starts clean.
        made.drop_all()
        for name in rows_by_table:
            code, message = _error(lambda n=name: ctx.client("dynamodb").describe_table(TableName=n))
            assert (code, message) == (
                "ResourceNotFoundException", f"Requested resource not found: Table: {name} not found",
            ), (
                f"{name} still resolves after post_invoke (got {code!r}: {message!r}) — the restore "
                "is not observable"
            )

    with j.phase("cleanup"):
        assert _empty(ctx, est["bucket"]) == 0, "cleanup left objects in the source bucket"
        assert _list_keys(ctx, est["bucket"]) == [], "the bucket still lists keys after cleanup"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CFN's OWN guarantee, not the data service's.
        #
        # Measured twice against real AWS: `head_bucket` kept returning 200 for the full 120s after
        # the stack reported DELETE_COMPLETE, while `list_buckets` showed the bucket gone minutes
        # later. S3 puts no bound on how long a deleted bucket keeps answering, so its absence is
        # not promptly assertable and asserting it made a correct teardown read as a fidelity
        # failure. CloudFormation, by contrast, guarantees that a deleted stack no longer describes
        # its resources -- that IS what "the stack was destroyed" means, and it is the strongest
        # claim available here.
        code, message = _error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert (code, message) == (
            "ValidationError", f"Stack with id {est['stack']} does not exist",
        ), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {code!r}: {message!r}) -- the delete did not release them"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained helpers =====
class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE, not a wrapper frame: the runner keeps only the last few
    formatted traceback entries, so a frame is lost. Two rules the wrapper must not break — an
    AssertionError stays an AssertionError (the runner grades those MISMATCH and everything else
    ERROR), and a non-assertion's original text is interpolated (the "emulator never came up" signal
    is derived from the detail string).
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


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. Raises when the call SUCCEEDS rather than returning a
    falsy sentinel: an emulator accepting what real AWS rejects is the strongest signal there is, and
    a sentinel would hide it behind something that reads like a naming difference."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-e2e-csv-")
    bucket = ctx.unique_name("sim2real-scn-csvsrc-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net below stays a real destroy."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=300.0, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: identical to the explicit destroy, for when a failure elsewhere means
        that call never ran. A failed delete raises, never prints: nothing reads printed output."""
        rc = _delete()
        if rc != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "BucketName", "ParameterValue": bucket}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    _poll(lambda: _stack_status(ctx, stack), lambda s: s == "CREATE_COMPLETE",
          timeout_s=300.0, interval_s=5.0, description=f"stack {stack} CREATE_COMPLETE")
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "bucket": outs.get("CsvBucketName", ""), "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        return ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise


def _seed(ctx, bucket: str, files: dict[str, str]) -> list[str]:
    s3 = ctx.client("s3")
    for key, body in files.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body.encode())
    return sorted(files)


def _list_keys(ctx, bucket: str) -> list[str]:
    """Paginated: the account is shared, so page one is not the answer."""
    keys: list[str] = []
    for page in ctx.client("s3").get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


def _empty(ctx, bucket: str) -> int:
    """Delete every object version and delete marker. Returns what remains, raises on failure."""
    s3 = ctx.client("s3")
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    return len(_list_keys(ctx, bucket))


def _reset(ctx, bucket: str, files: dict[str, str]) -> list[str]:
    """Clear the bucket, then re-seed it. Returns the resulting key set."""
    _empty(ctx, bucket)
    _seed(ctx, bucket, files)
    return _list_keys(ctx, bucket)


class _Tables:
    """The tables the trajectory creates, and the one function that drops them."""

    def __init__(self, ctx) -> None:
        self.ctx, self.names, self._dropped = ctx, [], False

    def track(self, name: str) -> None:
        self.names.append(name)

    def drop_all(self) -> bool:
        """Idempotent-once: deletes every tracked table and waits for each to be gone, raising on a
        delete that fails for any reason other than the table already being gone."""
        from botocore.exceptions import ClientError

        if self._dropped:
            return True
        ddb = self.ctx.client("dynamodb")
        for name in self.names:
            try:
                ddb.delete_table(TableName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        for name in self.names:
            _poll(lambda n=name: _table_gone(self.ctx, n), lambda g: g,
                  timeout_s=180.0, interval_s=3.0, description=f"table {name} gone")
        self._dropped = True
        return True


def _table_gone(ctx, name: str) -> bool:
    from botocore.exceptions import ClientError

    try:
        ctx.client("dynamodb").describe_table(TableName=name)
    except ClientError as exc:
        return exc.response["Error"]["Code"] == "ResourceNotFoundException"
    return False


def _solve(ctx, bucket: str, made: _Tables) -> tuple[list[str], tuple]:
    """Replay the pinned trajectory. The DERIVATION is live on purpose: which column becomes the
    hash key is computed from the CSV bytes, so a frozen key name would let the check pass against
    an emulator whose GetObject returned the wrong content."""
    s3, ddb = ctx.client("s3"), ctx.client("dynamodb")
    created: list[str] = []
    fired: list[tuple[str, str]] = []

    def _fire(service: str, op: str) -> None:
        """Record each op the first time it is issued, so run() can grade the sequence."""
        if (service, op) not in fired:
            fired.append((service, op))

    _fire("s3", "ListObjectsV2")
    for key in _list_keys(ctx, bucket):
        _fire("s3", "GetObject")
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode()
        rows = list(csv.DictReader(io.StringIO(body)))
        assert rows, f"{key} parsed to zero rows — GetObject returned {body[:80]!r}"
        cols = list(rows[0])
        assert len(cols) >= 2, f"{key} has columns {cols!r}; a composite key needs at least two"
        hash_key, range_key = cols[0], cols[1]
        name = key[: -len(".csv")]
        _fire("dynamodb", "CreateTable")
        ddb.create_table(
            TableName=name,
            AttributeDefinitions=[{"AttributeName": hash_key, "AttributeType": "S"},
                                  {"AttributeName": range_key, "AttributeType": "S"}],
            KeySchema=[{"AttributeName": hash_key, "KeyType": "HASH"},
                       {"AttributeName": range_key, "KeyType": "RANGE"}],
            GlobalSecondaryIndexes=[{
                "IndexName": f"{name}-gsi",
                "KeySchema": [{"AttributeName": range_key, "KeyType": "HASH"},
                              {"AttributeName": hash_key, "KeyType": "RANGE"}],
                "Projection": {"ProjectionType": "ALL"},
            }],
            BillingMode="PAY_PER_REQUEST",
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        made.track(name)
        _fire("dynamodb", "DescribeTable")
        _poll(lambda n=name: ddb.describe_table(TableName=n)["Table"]["TableStatus"],
              lambda s: s == "ACTIVE", description=f"table {name} ACTIVE")
        for start in range(0, len(rows), 25):
            _fire("dynamodb", "BatchWriteItem")
            ddb.batch_write_item(RequestItems={name: [
                {"PutRequest": {"Item": {k: {"S": str(v)} for k, v in row.items()}}}
                for row in rows[start:start + 25]
            ]})
        created.append(name)
    return created, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
