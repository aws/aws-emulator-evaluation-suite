"""e2e-investigate-athena-table-creation-origin-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-investigate-athena-table-creation-origin-lifecycle"

#: Carries both `e2e` and `lifecycle`, and the leading `deploy` names the deployments/ template
#: this check applies.
GROUP = "deploy-e2e-lifecycle"

SERVICES = ["athena", "cloudformation", "glue"]

#: FOUR phases: no setup phase, since the stack's own data bucket starts empty and there is
#: nothing to pre-seed before solve.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "glue-table-stack" / "template.json"

#: Stack teardown poll, in seconds. Over 300, so the suite's re-validation ceiling is lifted.
_DESTROY_DEADLINE_S = 600


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Deploys a Glue table stack, replays a frozen multi-call trajectory that resolves the
    table's owning database and stack and the storage-descriptor evidence that it is a table and
    not a view, asserts the read-only replay changes nothing, then destroys the stack.
    """
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> the phase trace survives a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        assert est["outputs"].get("TableName") == est["table"], (
            f"the stack exports TableName {est['outputs'].get('TableName')!r}, expected the bare "
            f"name {est['table']!r}: the solve below resolves the table from this export"
        )
        assert est["outputs"].get("StackName") == est["stack"], f"outputs {est['outputs']!r}"

    with j.phase("solve"):
        before = _snapshot(ctx, est)
        answer, fired = _solve(ctx, est["outputs"]["TableName"])
        # The frozen sequence is GRADED, not decoration.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert sorted(answer) == sorted(trajectory.ANSWER_FIELDS), (
            f"the replay produced fields {sorted(answer)!r}, the answer needs "
            f"{sorted(trajectory.ANSWER_FIELDS)!r}"
        )
        # The DERIVED values, reconciled against the estate rather than frozen.
        assert answer["database"] == est["db"], (
            f"SearchTables resolved database {answer['database']!r}, the stack created {est['db']!r}"
        )
        assert answer["physical_id"] == est["table"], (
            f"the candidate that resolved was {answer['physical_id']!r}; the Glue::Table physical id "
            f"is the bare name {est['table']!r}"
        )
        assert answer["stack_name"] == est["stack"], (
            f"the replay attributed the table to stack {answer['stack_name']!r}, it was created by "
            f"{est['stack']!r}"
        )
        assert answer["resource_type"] == "AWS::Glue::Table", (
            f"the replay read resource type {answer['resource_type']!r}"
        )
        assert answer["location"] == f"s3://{est['bucket']}/data/", (
            f"the storage descriptor points at {answer['location']!r}, not the stack's bucket"
        )
        assert answer["view_keys"] == [], f"the table carries view keys {answer['view_keys']!r}"
        assert answer["is_multi_dialect_view"] is False, (
            f"IsMultiDialectView is {answer['is_multi_dialect_view']!r}"
        )
        assert answer["glue_table_type"] is None and answer["athena_table_type"] is None, (
            f"a table declared with no TableType reports Glue {answer['glue_table_type']!r} / Athena "
            f"{answer['athena_table_type']!r}"
        )

    with j.phase("cleanup"):
        # COSMETIC: no autoDeleteObjects-style dependency remains for destroy (it empties the
        # bucket itself). What this phase grades is the read-only claim: solving changed nothing.
        after = _snapshot(ctx, est)
        assert after == before, (
            f"the estate moved across a READ-ONLY solve: {before!r} -> {after!r}"
        )
        assert after["objects"] == 0, f"the data bucket holds {after['objects']} objects; nothing writes"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's own guarantee, by NAME (the stack-id form keeps
        # answering after DELETE_COMPLETE).
        code, message = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} (got "
            f"{code!r})"
        )
        assert message == f"Stack with id {est['stack']} does not exist", (
            f"DescribeStackResources on the deleted stack {est['stack']!r} answered {message!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained plumbing =====
# The fixed investigation trajectory, as SDK operations (argv would freeze the CLI version too).
# The DERIVATIONS are not here: the database, the physical id that resolves, the stack and the
# resource type are all computed at run time.
class _Trajectory:
    #: First occurrence only, in order: search-tables -> describe-stack-resources (the candidate
    #: loop, then two projections of the same call) -> get-table. The last op is the check's own
    #: closing of the loop: Athena's metadata view of the same entry.
    OPS: tuple[tuple[str, str], ...] = (
        ("glue", "SearchTables"),
        ("cloudformation", "DescribeStackResources"),
        ("glue", "GetTable"),
        ("athena", "GetTableMetadata"),
    )

    #: The equivalent CLI calls; nothing executes them.
    UPSTREAM_ARGV: tuple[tuple[str, ...], ...] = (
        ("aws", "glue", "search-tables", "--region", "$REGION", "--search-text", "$BARE_TABLE",
         "--query", "TableList[?Name==`$BARE_TABLE`].DatabaseName | [0]", "--output", "text"),
        ("aws", "cloudformation", "describe-stack-resources", "--region", "$REGION",
         "--physical-resource-id", "$CAND"),
        ("aws", "cloudformation", "describe-stack-resources", "--region", "$REGION",
         "--physical-resource-id", "$PHYS_ID", "--query",
         "StackResources[?ResourceType==`AWS::Glue::Table`].StackName | [0]", "--output", "text"),
        ("aws", "glue", "get-table", "--region", "$REGION", "--database-name", "$DATABASE_NAME",
         "--name", "$BARE_TABLE", "--query",
         "Table.[StorageDescriptor.Location,ViewOriginalText,ViewExpandedText,IsMultiDialectView]",
         "--output", "json"),
    )

    #: The answer's fields; the replay asserts each one.
    ANSWER_FIELDS: tuple[str, ...] = (
        "database", "physical_id", "stack_name", "resource_type", "location", "view_keys",
        "is_multi_dialect_view", "glue_table_type", "athena_table_type",
    )


def _solve(ctx, table_name: str) -> tuple[dict, tuple]:
    """Replay the fixed investigation sequence; return (answer fields, ops fired). Returned, not
    asserted, so the comparison against _Trajectory.OPS is a graded assert in run()."""
    from botocore.exceptions import ClientError

    glue = ctx.client("glue")
    cfn = ctx.client("cloudformation")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    bare = table_name.rsplit("|", 1)[-1]

    op("glue", "SearchTables")

    def _dbs() -> list:
        hits = glue.search_tables(SearchText=bare).get("TableList", [])
        return [t["DatabaseName"] for t in hits if t["Name"] == bare]

    # The search index lags creation by seconds; poll to the first hit, as an agent would retry.
    dbs = _poll(_dbs, lambda d: len(d) >= 1, timeout_s=120.0, interval_s=3.0,
                description=f"SearchTables finds {bare}")
    database = dbs[0]

    op("cloudformation", "DescribeStackResources")
    physical, rows = "", []
    for cand in (table_name, bare, f"{database}|{bare}"):
        try:
            rows = cfn.describe_stack_resources(PhysicalResourceId=cand)["StackResources"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationError":
                raise
            continue
        physical = cand
        break
    glue_rows = [r for r in rows if r["ResourceType"] == "AWS::Glue::Table"]

    op("glue", "GetTable")
    t = glue.get_table(DatabaseName=database, Name=bare)["Table"]

    op("athena", "GetTableMetadata")
    meta = ctx.client("athena").get_table_metadata(
        CatalogName="AwsDataCatalog", DatabaseName=database, TableName=bare)["TableMetadata"]

    return {
        "database": database,
        "physical_id": physical,
        "stack_name": glue_rows[0]["StackName"] if glue_rows else "",
        "resource_type": glue_rows[0]["ResourceType"] if glue_rows else "",
        "location": t.get("StorageDescriptor", {}).get("Location", ""),
        "view_keys": sorted(k for k in ("ViewOriginalText", "ViewExpandedText") if k in t),
        "is_multi_dialect_view": t.get("IsMultiDialectView"),
        "glue_table_type": t.get("TableType"),
        "athena_table_type": meta.get("TableType"),
    }, tuple(fired)


def _snapshot(ctx, est: dict) -> dict:
    """What a write would move: the table's version and update time, the stack's resources keyed
    (their order is not a documented guarantee), and the data bucket's object count."""
    t = ctx.client("glue").get_table(DatabaseName=est["db"], Name=est["table"])["Table"]
    res: dict = {}
    for page in ctx.client("cloudformation").get_paginator("list_stack_resources").paginate(
            StackName=est["stack"]):
        for r in page["StackResourceSummaries"]:
            res[r["LogicalResourceId"]] = (r["ResourceType"], r["PhysicalResourceId"],
                                           r["ResourceStatus"], r["LastUpdatedTimestamp"])
    objects = 0
    for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=est["bucket"]):
        objects += len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])
    return {"table": (t.get("VersionId"), t.get("UpdateTime")), "resources": res, "objects": objects}


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check. The name rides in the
    exception MESSAGE; an AssertionError stays an AssertionError."""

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
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_error(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; a success fails the check -- for an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _empty_bucket(ctx, bucket: str) -> int:
    """Delete every object VERSION and delete marker; return what remains.

    The data bucket is versioned, so a plain delete_objects leaves versions behind and the bucket
    delete fails BucketNotEmpty. NoSuchBucket means nothing is left; any other failure raises, so a
    teardown that cannot empty the bucket is never reported as clean.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        left = 0
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            left += len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])
        return left
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_stack(ctx, template: Path, params: dict) -> dict:
    """Create the stack and wait for ANY terminal state. The delete (which first empties the
    stack's data bucket, standing in for an autoDeleteObjects custom resource) is registered
    BEFORE the create.

    Returns {"stack", "status", "outputs", "destroy"}; the caller asserts the status, so a
    deliberately failing template and a healthy one share one code path.
    """
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-athorigin-")
    state = {"deleted": None, "bucket": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the net below is still a real destroy."""
        if state["deleted"] is not None:
            return state["deleted"]
        if state["bucket"]:
            _empty_bucket(ctx, state["bucket"])
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=float(_DESTROY_DEADLINE_S), interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        rc = _delete()
        if rc != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE on cleanup")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=template.read_text(),
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=300.0, interval_s=3.0, description=f"stack {stack} reached a terminal state")
    outs: dict = {}
    if status == "CREATE_COMPLETE":
        outs = {o["OutputKey"]: o["OutputValue"]
                for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
        state["bucket"] = outs.get("BucketName")
    return {"stack": stack, "status": status, "outputs": outs, "destroy": _delete}



def _deploy_estate(ctx, *, table_type: str = "") -> dict:
    """Deploys the bucket + database + table stack under fresh names; asserts it built."""
    tok = ctx.unique_name("sim2real-athorigin-")
    db, table = f"{tok}-db", f"{tok}-tbl"
    params = {"DatabaseName": db, "TableName": table}
    if table_type:
        params["TableType"] = table_type
    est = _deploy_stack(ctx, TEMPLATE, params)
    assert est["status"] == "CREATE_COMPLETE", (
        f"stack {est['stack']} reached {est['status']!r}, not CREATE_COMPLETE - read its stack "
        f"events for the resource that failed"
    )
    est.update(db=db, table=table, bucket=est["outputs"].get("BucketName", ""))
    assert est["bucket"], f"the stack produced no BucketName output: {est['outputs']!r}"
    return est


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
