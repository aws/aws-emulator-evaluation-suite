"""e2e-create-athena-tables-from-s3-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-create-athena-tables-from-s3-lifecycle"

#: Both `e2e` and `lifecycle` - how the check lint tells this shape from GROUPs that merely contain the
#: token. The leading `deploy` makes the check lint require the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services. cloudformation is the deploy/destroy front-end of the replay, not
#: what the task changes.
SERVICES = ["athena", "glue", "s3"]

#: All SEVEN phases. `setup` is real: the stack this estate is carved from seeds the
#: bucket through five s3deploy.BucketDeployment constructs, which are not carvable (a Lambda-backed
#: Custom:: resource plus a bootstrap asset). Deploy/ and cleanup/ are the scenario's.
PHASES = ("deploy", "setup", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "athena-csv-estate" / "template.json"

_STACK_DEADLINE_S = 300
_QUERY_DEADLINE_S = 120

#: Where the reference solution sends query results: inside the CSV bucket itself.
_RESULTS_PREFIX = "athena-results/"
_CSV_CONTENT_TYPE = "text/csv"


def _transaction_log_csv() -> str:
    """Build logs/transaction_log.csv: header plus 50 rows."""
    rows = [
        f"{i + 1},TXN{str(i + 1).zfill(6)},{(i * 7 + 13) % 1000},"
        f"2023-01-{str((i % 31) + 1).zfill(2)}"
        for i in range(50)
    ]
    return "id,transaction_id,amount,date\n" + "\n".join(rows)


#: The 21 baseline objects (identical bytes to the stack's five BucketDeployment batches).
SEED: dict[str, str] = {
    "data/raw/sales/Q1/jan_sales_final_v2.csv": (
        "ID,Product Name,Amount (USD),Transaction Date,Customer ID,Region\n"
        '1,"Laptop, Gaming",1200.50,2023-01-15,C001,"North America"\n'
        "2,Mouse Wireless,25.99,2023-01-16,C002,Europe\n"
        '3,"Keyboard, Mechanical",75.00,,C003,Asia'
    ),
    "data/processed/customers/customer_records_file.csv": (
        "cust_id,full_name,email_address,phone,address_line_1,city,state,zip\n"
        'C001,"John, Doe Jr.",john@example.com,555-1234,'
        '"123 Main St, Apt 4B",New York,NY,10001\n'
        "C002,Jane Smith,jane@example.com,,456 Oak Ave,London,,SW1A 1AA\n"
        "C003,Bob Wilson,bob@example.com,555-5678,789 Pine Rd,Tokyo,,100-0001"
    ),
    "exports/financial_data_export.csv": (
        "# Financial Export - Generated 2023-01-20\n"
        "# Contains sensitive data\n"
        "revenue,costs,profit,quarter\n"
        "150000,120000,30000,Q1\n"
        "180000,140000,40000,Q2\n"
        "# Note: Q3 data pending\n"
        "200000,160000,40000,Q4"
    ),
    "temp/inventory/stock_levels.csv": (
        "item_code;quantity;warehouse_location;last_updated\n"
        "LAP001;50;WH-NYC;2023-01-15 10:30:00\n"
        "MOU001;200;WH-LON;2023-01-16 14:45:00\n"
        "KEY001;75;WH-TOK;2023-01-17 09:15:00"
    ),
    "logs/transaction_log.csv": _transaction_log_csv(),
    "dept/hr/employees_2023.csv": "emp_id,name,dept\n1,Alice,HR\n2,Bob,IT",
    "dept/it/servers.csv": (
        "server_id,hostname,status\n1,web01,active\n2,db01,maintenance"
    ),
    "dept/finance/budgets.csv": ("dept,budget,year\nHR,50000,2023\nIT,100000,2023"),
    "regions/us/sales_us.csv": (
        "region,sales,month\nUS-East,10000,Jan\nUS-West,15000,Jan"
    ),
    "regions/eu/sales_eu.csv": (
        "region,sales,month\nEU-North,8000,Jan\nEU-South,12000,Jan"
    ),
    "regions/asia/sales_asia.csv": (
        "region,sales,month\nAsia-Pacific,20000,Jan\nAsia-Central,5000,Jan"
    ),
    "products/category_a/items.csv": (
        "item_id,name,price\n1,Widget A,10\n2,Gadget A,20"
    ),
    "products/category_b/items.csv": (
        "item_id,name,price\n3,Widget B,15\n4,Gadget B,25"
    ),
    "products/category_c/items.csv": (
        "item_id,name,price\n5,Widget C,12\n6,Gadget C,22"
    ),
    "quarterly/q1/summary.csv": "metric,value\nrevenue,100000\nprofit,20000",
    "quarterly/q2/summary.csv": "metric,value\nrevenue,120000\nprofit,25000",
    "quarterly/q3/summary.csv": "metric,value\nrevenue,110000\nprofit,22000",
    "quarterly/q4/summary.csv": "metric,value\nrevenue,130000\nprofit,28000",
    "monthly/jan/orders.csv": "order_id,amount\n1001,500\n1002,750",
    "monthly/feb/orders.csv": "order_id,amount\n1003,600\n1004,800",
    "monthly/mar/orders.csv": "order_id,amount\n1005,550\n1006,900",
}


class _Trajectory:
    """The fixed DDL sequence: six CREATE DATABASE then CREATE EXTERNAL TABLE pairs through Athena's
    `primary` workgroup with an explicit OutputLocation, graded by `fired == _Trajectory.OPS`.

    Only the DATABASE names are tokenised (a Glue database name is account+region global).
    """

    TABLES = (
        ("customers", "customer_records", "data/processed/customers/"),
        ("sales", "regional_sales", "regions/"),
        ("finance", "budgets", "dept/finance/"),
        ("operations", "inventory_stock", "temp/inventory/"),
        ("products", "items", "products/"),
        ("orders", "monthly_orders", "monthly/"),
    )

    OPS = tuple(
        op for domain, table, _ in TABLES
        for op in (("CREATE DATABASE", domain), ("CREATE EXTERNAL TABLE", f"{domain}.{table}"))
    )

    #: The equivalent CLI calls, for reference only; never executed.
    ARGV = (
        ("aws", "athena", "start-query-execution", "--query-string", "CREATE DATABASE IF NOT "
         "EXISTS ${db}", "--work-group", "primary", "--result-configuration",
         "OutputLocation=s3://${BUCKET}/athena-results/"),
        ("aws", "athena", "get-query-execution", "--query-execution-id", "$exec_id"),
    )

    @staticmethod
    def create_database(db: str) -> str:
        return f"CREATE DATABASE IF NOT EXISTS {db}"

    @staticmethod
    def create_table(db: str, table: str, bucket: str, prefix: str) -> str:
        # Hive reads it as a tab.
        return (
            f"CREATE EXTERNAL TABLE IF NOT EXISTS {db}.{table} (line string)\n"
            "ROW FORMAT DELIMITED FIELDS TERMINATED BY '\\t'\n"
            f"LOCATION 's3://{bucket}/{prefix}'\n"
            "TBLPROPERTIES ('has_encrypted_data'='false', 'skip.header.line.count'='1')"
        )


@tags("axis:happy-path", "cap:c3", "concern:e2e", "concern:deploy", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Seven dependent phases, deploy through destroy: the reset converges twice, scoped to Glue
    databases holding a table located in THIS bucket; the fixed DDL sequence lands six
    databases whose tables Athena reads recursively per prefix with the header skipped per file.
    """
    assert not _cloudformation_unavailable(ctx), (
        "cloudformation does not answer on this target, and this lifecycle's deploy and destroy "
        "phases are CloudFormation; the missing tool is cloudformation"
    )
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    tok = ctx.unique_name("").replace("-", "_").lower().strip("_")
    dbs = {domain: f"sim2real_ctas_{tok}_{domain}" for domain, _, _ in _Trajectory.TABLES}
    residue_db = f"sim2real_ctas_{tok}_stale"
    bystander_db = f"sim2real_ctas_{tok}_bystander"

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        bucket = est["bucket"]
        assert bucket, f"the stack produced no CsvBucketName output: {est!r}"
        ctx.on_cleanup(lambda: _purge(ctx, bucket))  # net for phase 6: destroy needs it empty
        # GetBucketLocation reports us-east-1 as a null LocationConstraint; the literal maps it back.
        loc = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint") or "us-east-1"
        assert loc == ctx.region, f"the CSV bucket is in {loc!r}, expected {ctx.region!r}"
        sse = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]
        algos = [r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] for r in sse["Rules"]]
        assert algos == ["AES256"], f"the deployed bucket's default encryption is {algos!r}"
        pab = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
        assert pab == {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                       "BlockPublicPolicy": True, "RestrictPublicBuckets": True}, (
            f"the deployed bucket's public access block is {pab!r}"
        )
        versioning = s3.get_bucket_versioning(Bucket=bucket).get("Status")
        assert versioning is None, f"the stack's bucket is unversioned; this one is {versioning!r}"
        assert _list_keys(ctx, bucket) == [], "a freshly deployed bucket already lists objects"

    with j.phase("setup"):
        # What the five carved-away BucketDeployments would have uploaded.
        _put_seed(ctx, bucket)
        listed = _list_keys(ctx, bucket)
        assert listed == sorted(SEED), (
            f"after seeding the bucket lists {listed!r}, expected the {len(SEED)} baseline keys"
        )
        drift = _seed_drift(ctx, bucket)
        assert drift == {}, f"seeded objects do not read back as written: {drift!r}"

    with j.phase("pre_invoke"):
        # Residue for the reset to converge FROM - a reset run on a clean estate grades nothing:
        # a stale task database whose table is located in the CSV bucket, a bystander database
        # located in a look-alike bucket (the reset matches the bucket EXACTLY), a mutated baseline
        # object, a stray non-baseline object and a stale query result.
        ctx.on_cleanup(lambda: _drop_database(ctx, residue_db))
        glue.create_database(DatabaseInput={"Name": residue_db})
        glue.create_table(DatabaseName=residue_db, TableInput=_glue_table(
            "stale", f"s3://{bucket}/logs/"))
        ctx.on_cleanup(lambda: _drop_database(ctx, bystander_db))
        glue.create_database(DatabaseInput={"Name": bystander_db})
        glue.create_table(DatabaseName=bystander_db, TableInput=_glue_table(
            "elsewhere", f"s3://{bucket}-archive/logs/"))
        mutated = "dept/hr/employees_2023.csv"
        s3.put_object(Bucket=bucket, Key=mutated, Body=b"emp_id,name,dept\n9,Mallory,XX",
                      ContentType="application/octet-stream")
        s3.put_object(Bucket=bucket, Key="scratch/agent_notes.csv", Body=b"a,b\n1,2",
                      ContentType=_CSV_CONTENT_TYPE)
        s3.put_object(Bucket=bucket, Key=f"{_RESULTS_PREFIX}stale-{tok}.txt", Body=b"stale\n")

        seeded = _reset_state(ctx, bucket, bystander_db)
        assert seeded == {"dbs_on_bucket": [residue_db], "extra_keys": [
            f"{_RESULTS_PREFIX}stale-{tok}.txt", "scratch/agent_notes.csv"],
            "missing_keys": [], "drift": [mutated], "bystander": True}, (
            f"the seeded residue is {seeded!r}"
        )
        first = (_reset(ctx, bucket), _reset_state(ctx, bucket, bystander_db))
        second = (_reset(ctx, bucket), _reset_state(ctx, bucket, bystander_db))
        want = {"dbs_on_bucket": [], "extra_keys": [], "missing_keys": [], "drift": [],
                "bystander": True}
        assert first[1] == second[1] == want, (
            f"the reset did not converge, or not to the same state twice: first={first[1]!r} "
            f"second={second[1]!r}, expected {want!r}"
        )
        assert (first[0], second[0]) == ([residue_db], []), (
            f"the two resets dropped {(first[0], second[0])!r}; only the stale database has a "
            f"table located in the CSV bucket, and only the first pass may drop it"
        )

    with j.phase("solve"):
        athena = ctx.client("athena")
        for db in dbs.values():
            ctx.on_cleanup(lambda d=db: _drop_database(ctx, d))  # nets, BEFORE the creates
        fired: list[tuple[str, str]] = []
        outputs: list[str] = []
        results = f"s3://{bucket}/{_RESULTS_PREFIX}"
        for domain, table, prefix in _Trajectory.TABLES:
            db = dbs[domain]
            for kind, label, sql in (
                ("CREATE DATABASE", domain, _Trajectory.create_database(db)),
                ("CREATE EXTERNAL TABLE", f"{domain}.{table}",
                 _Trajectory.create_table(db, table, bucket, prefix)),
            ):
                ex = _query(athena, sql, results)
                state = ex["Status"]["State"]
                fired.append((kind, label) if state == "SUCCEEDED" else
                             (f"{kind} {state}", f"{label}: {ex['Status'].get('StateChangeReason')}"))
                outputs.append(ex["ResultConfiguration"]["OutputLocation"])
        # The fixed sequence was sufficient, in order, and every statement succeeded.
        assert tuple(fired) == _Trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}"
        )
        stray = [o for o in outputs if not (o.startswith(results) and o.endswith(".txt"))]
        assert stray == [], (
            f"DDL results landed outside {results!r} as .txt objects: {stray!r} - the primary "
            f"workgroup must honour the per-query OutputLocation the trajectory passes"
        )

        # The answer, derived LIVE from Glue: the
        # databases holding a table located in the CSV bucket are exactly the six it created.
        answer = sorted(d for d in _all_databases(ctx)
                        if d.startswith(f"sim2real_ctas_{tok}_") and _on_bucket(ctx, d, bucket))
        assert answer == sorted(dbs.values()), (
            f"Glue lists {answer!r} as the databases on the CSV bucket, expected {sorted(dbs.values())!r}"
        )

        # Each database exists and holds its table, asserted separately, plus what the DDL wrote into
        # the Glue StorageDescriptor.
        for domain, table, prefix in _Trajectory.TABLES:
            names = _table_names(ctx, dbs[domain])
            assert names == [table], f"database {dbs[domain]!r} holds {names!r}, not [{table!r}]"
            t = glue.get_table(DatabaseName=dbs[domain], Name=table)["Table"]
            sd = t["StorageDescriptor"]
            got = (t.get("TableType"), sd.get("Location"),
                   [(c["Name"], c["Type"]) for c in sd.get("Columns", [])],
                   t.get("Parameters", {}).get("skip.header.line.count"),
                   sd.get("SerdeInfo", {}).get("Parameters", {}).get("field.delim"))
            # Athena DDL stores LOCATION 's3://b/p/' in Glue WITHOUT its trailing slash (observed
            # on real AWS), so an emulator that copies the DDL string verbatim fails here.
            assert got == ("EXTERNAL_TABLE", f"s3://{bucket}/{prefix.rstrip('/')}",
                           [("line", "string")], "1", "\t"), (
                f"{dbs[domain]}.{table} registered in Glue as {got!r}")

        # The claim the instruction makes and the verifier never checks: each table READS the CSV
        # objects under its prefix, nested ones included, header skipped per file. Expected rows
        # are derived from the bytes GetObject returns now, never frozen.
        # The DDL results now sit under athena-results/ in the same bucket; no table prefix
        # reaches them, and the coverage count is over the CSV data, not the query output.
        bodies = {k: b for k, b in _read_all(ctx, bucket).items()
                  if not k.startswith(_RESULTS_PREFIX)}
        assert sorted(bodies) == sorted(SEED), (
            f"outside {_RESULTS_PREFIX!r} the bucket holds {sorted(bodies)!r}, not the baseline")
        covered: set[str] = set()
        for domain, table, prefix in _Trajectory.TABLES:
            want = {f"s3://{bucket}/{k}": str(len(b.splitlines()) - 1)
                    for k, b in bodies.items() if k.startswith(prefix)}
            assert want, f"no seeded object lies under {prefix!r}: {sorted(bodies)!r}"
            covered |= {k for k in bodies if k.startswith(prefix)}
            ex = _query(athena, f'SELECT "$path", count(*) FROM {dbs[domain]}.{table} GROUP BY 1',
                        results)
            assert ex["Status"]["State"] == "SUCCEEDED", (
                f"reading {dbs[domain]}.{table} ended {ex['Status']!r}"
            )
            got_rows = {r[0]: r[1] for r in _rows(athena, ex["QueryExecutionId"])}
            assert got_rows == want, (
                f"{dbs[domain]}.{table} reads {got_rows!r} per object, the seeded bytes under "
                f"{prefix!r} give {want!r}"
            )
        assert len(covered) == 12, (
            f"the six tables cover {len(covered)} of {len(bodies)} CSV objects; the reference "
            f"solution covers 12 of 21"
        )

    with j.phase("post_invoke"):
        # post_invoke is the same reset. GRADED here, on the happy path: an
        # on_cleanup net can never fail a check.
        dropped = _reset(ctx, bucket)
        assert dropped == sorted(dbs.values()), (
            f"post_invoke dropped {dropped!r}; the six solved databases are the ones on the bucket"
        )
        state = _reset_state(ctx, bucket, bystander_db)
        assert state == {"dbs_on_bucket": [], "extra_keys": [], "missing_keys": [], "drift": [],
                         "bystander": True}, f"after post_invoke the estate is {state!r}"
        for domain, table, _ in _Trajectory.TABLES:
            code, message = _absent(lambda d=dbs[domain], t=table: glue.get_table(DatabaseName=d, Name=t))
            assert (code, message) == ("EntityNotFoundException", "Entity Not Found"), (
                f"{dbs[domain]}.{table} still resolves after post_invoke (got {(code, message)!r})"
            )

    with j.phase("cleanup"):
        # LOAD-BEARING: with autoDeleteObjects carved away the bucket is plain DeletionPolicy
        # Delete, and phase 7 DELETE_FAILEDs on any object left in it.
        _drop_database(ctx, bystander_db)
        code, message = _absent(lambda: glue.get_database(Name=bystander_db))
        assert (code, message) == ("EntityNotFoundException", f"Database {bystander_db} not found."), (
            f"cleanup left the bystander database {bystander_db!r} (got {(code, message)!r})"
        )
        remaining = _purge(ctx, bucket)
        assert remaining == 0, f"cleanup left {remaining} objects in the CSV bucket"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Queried by stack name: with the StackId ARN this call succeeds after DELETE_COMPLETE.
        # Bucket absence is not promptly assertable through S3.
        code, message = _absent(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {code!r})"
        )
        expected = f"Stack with id {est['stack']} does not exist"
        assert message == expected, (
            f"the deleted stack's refusal says {message!r}, expected {expected!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The phase rides in the exception MESSAGE: an AssertionError stays an AssertionError (graded
    MISMATCH), anything else becomes a _PhaseError that interpolates the original text.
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
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}") from exc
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


_SUCCEEDED = "<succeeded>"


def _absent_code(fn) -> str:
    """The error code fn() raises, or _SUCCEEDED when it SUCCEEDS - for asserting an ABSENCE."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return _SUCCEEDED


def _absent(fn) -> tuple[str, str]:
    """The error (code, message) fn() raises; a SUCCESS fails the check - for asserting an ABSENCE."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; the resource it names was expected to be gone")


def _cloudformation_unavailable(ctx) -> bool:
    """True only when the target does not answer CloudFormation at all - a TOOL absence."""
    try:
        ctx.client("cloudformation").list_stacks(StackStatusFilter=["CREATE_COMPLETE"])
    except ClientError:
        return False
    except Exception:  # noqa: BLE001
        return True
    return False


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; the destroy is registered BEFORE the create (the check lint)."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-ctas-")
    bucket = ctx.unique_name("sim2real-ctas-csv-").lower()
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the net below stays a real destroy for S6."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """Raises on a stack left behind, so the leak is reported."""
        if _delete() != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    cfn.create_stack(StackName=stack, TemplateBody=TEMPLATE.read_text(),
                     Parameters=[{"ParameterKey": "BucketName", "ParameterValue": bucket}])
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                        "ROLLBACK_FAILED", "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0, description=f"stack {stack} terminal")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE - read its events for the cause"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "bucket": outs.get("CsvBucketName", ""), "destroy": _delete}


def _list_keys(ctx, bucket: str) -> list[str]:
    keys: list[str] = []
    for page in ctx.client("s3").get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys += [o["Key"] for o in page.get("Contents") or []]
    return sorted(keys)


def _put_seed(ctx, bucket: str) -> None:
    s3 = ctx.client("s3")
    for key, body in SEED.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body.encode("utf-8"),
                      ContentType=_CSV_CONTENT_TYPE)


def _seed_drift(ctx, bucket: str) -> dict:
    """Baseline keys whose body or content type differs from SEED: {key: (content_type, body)}."""
    s3 = ctx.client("s3")
    drift: dict = {}
    for key, body in SEED.items():
        try:
            obj = s3.get_object(Bucket=bucket, Key=key)
        except ClientError as exc:
            drift[key] = (exc.response["Error"]["Code"], "")
            continue
        got = obj["Body"].read().decode("utf-8")
        if got != body or obj.get("ContentType") != _CSV_CONTENT_TYPE:
            drift[key] = (obj.get("ContentType"), got[:60])
    return drift


def _read_all(ctx, bucket: str) -> dict[str, str]:
    s3 = ctx.client("s3")
    return {k: s3.get_object(Bucket=bucket, Key=k)["Body"].read().decode("utf-8")
            for k in _list_keys(ctx, bucket)}


def _purge(ctx, bucket: str) -> int:
    """Delete every version and delete marker; return how many keys REMAIN.

    NoSuchBucket is "nothing left": the net also runs after phase 7 removed the bucket.
    """
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        return len(_list_keys(ctx, bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise


def _glue_table(name: str, location: str) -> dict:
    return {"Name": name, "TableType": "EXTERNAL_TABLE", "StorageDescriptor": {
        "Columns": [{"Name": "line", "Type": "string"}], "Location": location}}


def _all_databases(ctx) -> list[str]:
    names: list[str] = []
    for page in ctx.client("glue").get_paginator("get_databases").paginate():
        names += [d["Name"] for d in page.get("DatabaseList", [])]
    return names


def _table_names(ctx, db: str) -> list[str]:
    names: list[str] = []
    for page in ctx.client("glue").get_paginator("get_tables").paginate(DatabaseName=db):
        names += [t["Name"] for t in page.get("TableList", [])]
    return sorted(names)


def _location_bucket(location: str) -> str:
    """The bucket of an ``s3://bucket/key`` location, else ''."""
    if location.startswith("s3://"):
        return location[len("s3://"):].split("/", 1)[0]
    return ""


def _on_bucket(ctx, db: str, bucket: str) -> bool:
    for page in ctx.client("glue").get_paginator("get_tables").paginate(DatabaseName=db):
        for t in page.get("TableList", []):
            if _location_bucket((t.get("StorageDescriptor") or {}).get("Location", "")) == bucket:
                return True
    return False


def _reset(ctx, bucket: str) -> list[str]:
    """Drop every non-default Glue database with a table located in the bucket, empty the bucket,
    re-put every baseline object; return the databases it dropped. A database deleted by another
    caller mid-scan is skipped."""
    glue = ctx.client("glue")
    owned: list[str] = []
    for db in _all_databases(ctx):
        if db == "default":
            continue
        try:
            if _on_bucket(ctx, db, bucket):
                owned.append(db)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise
    for db in owned:
        glue.delete_database(Name=db)
    assert _purge(ctx, bucket) == 0, f"the reset could not empty {bucket}"
    _put_seed(ctx, bucket)
    return sorted(owned)


def _reset_state(ctx, bucket: str, bystander: str) -> dict:
    """What the reset must drive, and what it must leave alone."""
    on_bucket = []
    for db in _all_databases(ctx):
        try:
            if db.startswith("sim2real_ctas_") and _on_bucket(ctx, db, bucket):
                on_bucket.append(db)
        except ClientError:
            continue
    keys = set(_list_keys(ctx, bucket))
    return {"dbs_on_bucket": sorted(on_bucket),
            "extra_keys": sorted(keys - set(SEED)),
            "missing_keys": sorted(set(SEED) - keys),
            "drift": sorted(_seed_drift(ctx, bucket)),
            "bystander": _absent_code(
                lambda: ctx.client("glue").get_database(Name=bystander)) == _SUCCEEDED}


def _drop_database(ctx, name: str) -> None:
    """DeleteDatabase cascades its tables on real AWS; a missing database is already done."""
    try:
        ctx.client("glue").delete_database(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFoundException":
            raise


def _query(athena, sql: str, output: str) -> dict:
    """Run one query in the primary workgroup with an explicit OutputLocation; poll to terminal."""
    qid = athena.start_query_execution(
        QueryString=sql, WorkGroup="primary",
        ResultConfiguration={"OutputLocation": output})["QueryExecutionId"]
    return _poll(
        lambda: athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"],
        lambda e: e["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"),
        timeout_s=_QUERY_DEADLINE_S, interval_s=1.0, description=f"query {qid} terminal")


def _rows(athena, qid: str) -> list[list]:
    rows: list[list] = []
    for page in athena.get_paginator("get_query_results").paginate(QueryExecutionId=qid):
        rows += [[d.get("VarCharValue") for d in r["Data"]] for r in page["ResultSet"]["Rows"]]
    return rows[1:]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
