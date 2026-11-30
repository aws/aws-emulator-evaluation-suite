"""e2e-glue-tsd-database-tables-schema-lifecycle."""

from __future__ import annotations

import contextlib
import sys
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-glue-tsd-database-tables-schema-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: The subject service only; CloudFormation and S3 are infrastructure (deploy, data bucket).
SERVICES = ["glue"]

#: Execution order, entered through `with` blocks. No setup phase: the template defines the
#: database and table directly, and the task is read-only, so there is nothing to reset.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "glue-external-catalog" / "template.json"

#: Stack poll budget in seconds; a create plus a delete plus four phases can exceed 300 s.
_STACK_DEADLINE_S = 600

#: The template's declared (name, type) columns, in order, for grading what CloudFormation stored.
_DECLARED_COLUMNS = (("id", "bigint"), ("name", "string"), ("created_date", "date"))


# The reference solution as SDK operations: GetTables once, then GetTable three times per table
# (TableType, Location, Columns). OPS records first issue only; the call count is graded separately.
class _Trajectory:
    OPS = (
        ("glue", "GetTables"),
        ("glue", "GetTable"),
    )
    GET_TABLE_PER_TABLE = 3

    #: The equivalent CLI argv; not executed.
    UPSTREAM_ARGV = (
        ("aws", "glue", "get-tables", "--database-name", "$DATABASE_NAME", "--region", "$REGION",
         "--query", "TableList[].Name", "--output", "text"),
        ("aws", "glue", "get-table", "--database-name", "$DATABASE_NAME", "--name", "$NAME",
         "--region", "$REGION", "--query", "Table.TableType", "--output", "text"),
        ("aws", "glue", "get-table", "--database-name", "$DATABASE_NAME", "--name", "$NAME",
         "--region", "$REGION", "--query", "Table.StorageDescriptor.Location", "--output", "text"),
        ("aws", "glue", "get-table", "--database-name", "$DATABASE_NAME", "--name", "$NAME",
         "--region", "$REGION", "--query", "Table.StorageDescriptor.Columns[].[Name,Type]",
         "--output", "text"),
    )


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:e2e", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deploy a Glue external table via CloudFormation, read it back, verify no mutation, destroy.

    Asserts stored columns/formats/SerDe/Location, the derived answer, an unchanged catalog and
    empty bucket after a read-only solve, and that the deleted stack's resources are gone.
    """
    # The database and bucket names are account/global-scoped, so both are unique; the table is not.
    db = ctx.unique_name("sim2real-scn-e2etsd-").replace("-", "_").lower()
    table = "sample_events"
    bucket = ctx.unique_name("sim2real-scn-e2etsd-data-").lower()

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx, db, table, bucket)
        glue = ctx.client("glue")
        assert (est["database"], est["bucket"]) == (db, bucket), (
            f"the stack's outputs are {(est['database'], est['bucket'])!r}, expected {(db, bucket)!r}"
        )
        rec = glue.get_database(Name=db)["Database"]
        assert rec.get("Description") == "Sample dataset for analytics", (
            f"the deployed database carries Description {rec.get('Description')!r}"
        )
        deployed = glue.get_table(DatabaseName=db, Name=table)["Table"]
        sd = deployed["StorageDescriptor"]
        assert [(c["Name"], c["Type"]) for c in sd["Columns"]] == list(_DECLARED_COLUMNS), (
            f"AWS::Glue::Table stored columns {sd['Columns']!r}, the template declares "
            f"{list(_DECLARED_COLUMNS)!r}"
        )
        assert (sd.get("InputFormat"), sd.get("OutputFormat"),
                sd.get("SerdeInfo", {}).get("SerializationLibrary")) == (
            "org.apache.hadoop.mapred.TextInputFormat",
            "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"), (
            f"the deployed table's formats/SerDe are {(sd.get('InputFormat'), sd.get('OutputFormat'), sd.get('SerdeInfo'))!r}"
        )
        versioning = ctx.client("s3").get_bucket_versioning(Bucket=bucket).get("Status")
        assert versioning == "Enabled", f"the carved bucket reports versioning {versioning!r}"
        baseline = (deployed["VersionId"], deployed["UpdateTime"])

    with j.phase("solve"):
        answer, fired, calls = _solve(ctx, db)
        assert fired == _Trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}"
        )
        assert calls["GetTable"] == _Trajectory.GET_TABLE_PER_TABLE * len(answer), (
            f"the trajectory issued {calls['GetTable']} GetTable calls for {len(answer)} tables; "
            f"the solve issues {_Trajectory.GET_TABLE_PER_TABLE} per table"
        )
        assert sorted(answer) == [table], (
            f"the trajectory found tables {sorted(answer)!r} in {db!r}, the estate holds one: {table!r}"
        )
        got = answer[table]
        assert got["type"] == "EXTERNAL_TABLE", f"the trajectory reports TableType {got['type']!r}"
        assert got["columns"] == list(_DECLARED_COLUMNS), (
            f"the trajectory reports columns {got['columns']!r}"
        )
        # The Location must parse as s3://<the stack's bucket>/data/.
        scheme, _, rest = got["location"].partition("://")
        loc_bucket, _, loc_prefix = rest.partition("/")
        assert (scheme, loc_bucket, loc_prefix) == ("s3", est["bucket"], "data/"), (
            f"the table's Location {got['location']!r} does not resolve to s3://{est['bucket']}/data/"
        )
        assert got["each_call_agrees"] is True, (
            f"the three GetTable reads of {table!r} disagreed: {got['reads']!r}"
        )

    with j.phase("cleanup"):
        # The bucket has no autoDeleteObjects, so destroy fails if anything is left in it; a
        # read-only solve must also leave the table's VersionId and UpdateTime unmoved.
        now = glue.get_table(DatabaseName=db, Name=table)["Table"]
        assert (now["VersionId"], now["UpdateTime"]) == baseline, (
            f"a read-only trial moved the table from {baseline!r} to "
            f"{(now['VersionId'], now['UpdateTime'])!r}"
        )
        versions = glue.get_table_versions(DatabaseName=db, TableName=table)["TableVersions"]
        assert [v["VersionId"] for v in versions] == ["0"], (
            f"the table's history after a read-only trial is {[v['VersionId'] for v in versions]!r}"
        )
        assert _empty(ctx, bucket) == 0, "cleanup left object versions in the data bucket"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Use the stack NAME: the StackId form keeps describing DELETE_COMPLETE resources.
        code, message = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        want = f"Stack with id {est['stack']} does not exist"
        assert (code, message) == ("ValidationError", want), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {(code, message)!r}, expected {('ValidationError', want)!r}) -- the delete did "
            f"not release them"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"



class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Names the failing phase in the exception message, keeping AssertionError as AssertionError
    and preserving a non-assertion's original text."""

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
        """Printed from on_cleanup, so it survives a timeout."""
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


def _deploy_estate(ctx, db: str, table: str, bucket: str) -> dict:
    """Apply the template; register the delete BEFORE the create and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-e2etsd-stk-")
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
        """The on_cleanup slot: empty the bucket (a failed run may have left versions), then the same
        delete body. Never raises; reports a leak on stderr."""
        _empty(ctx, bucket)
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
        Parameters=[{"ParameterKey": "DatabaseName", "ParameterValue": db},
                    {"ParameterKey": "TableName", "ParameterValue": table},
                    {"ParameterKey": "BucketName", "ParameterValue": bucket}],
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
    return {"stack": stack, "database": outs.get("DatabaseName", ""),
            "bucket": outs.get("BucketName", ""), "destroy": _delete}


def _empty(ctx, bucket: str) -> int:
    """Delete every object version and delete marker. Returns how many remain.

    NoSuchBucket is not a failure: this also runs at cleanup after the stack is destroyed.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        left = 0
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            left += len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])
        return left
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        print(f"could not empty {bucket}: {exc}", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001
        print(f"could not empty {bucket}: {type(exc).__name__}: {exc}", file=sys.stderr)
    return -1


def _solve(ctx, db: str) -> tuple[dict, tuple, dict]:
    """Run the reference call sequence; return (derived answer, ops fired, per-op call counts).

    Each table's type, location and columns come from three separate GetTable reads.
    """
    glue = ctx.client("glue")
    fired: list[tuple[str, str]] = []
    calls = {"GetTables": 0, "GetTable": 0}

    def op(name: str) -> None:
        calls[name] += 1
        if ("glue", name) not in fired:
            fired.append(("glue", name))

    names: list[str] = []
    token = None
    while True:
        op("GetTables")
        page = glue.get_tables(DatabaseName=db, **({"NextToken": token} if token else {}))
        names.extend(t["Name"] for t in page["TableList"])
        token = page.get("NextToken")
        if not token:
            break

    answer: dict = {}
    for name in names:
        reads = []
        for _ in range(_Trajectory.GET_TABLE_PER_TABLE):
            op("GetTable")
            reads.append(glue.get_table(DatabaseName=db, Name=name)["Table"])
        answer[name] = {
            "type": reads[0]["TableType"],
            "location": reads[1]["StorageDescriptor"]["Location"],
            "columns": [(c["Name"], c["Type"]) for c in reads[2]["StorageDescriptor"]["Columns"]],
            "each_call_agrees": reads[0] == reads[1] == reads[2],
            "reads": [r.get("VersionId") for r in reads],
        }
    return answer, tuple(fired), calls


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
