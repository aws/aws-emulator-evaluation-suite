"""e2e-kds-firehose-iceberg-athena-lifecycle."""

from __future__ import annotations

import contextlib
import json
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-kds-firehose-iceberg-athena-lifecycle"

#: An e2e lifecycle check with a deployments/ sibling template.
GROUP = "deploy-e2e-lifecycle"

#: The claim's subject services. cloudformation is exercised hard, but as INFRASTRUCTURE of the
#: replay — the deploy/destroy front end — not as what is under test. iam is the same: the role is a
#: precondition the estate hands over, not a claim.
SERVICES = ["firehose", "glue", "kinesis", "s3"]

#: Six dependent phases, each depending on the one before: deploy a precondition estate, seed and
#: reset its data plane, solve, verify the solve's teardown, sweep estate-level residue, then
#: destroy. No `setup` phase: nothing here needs seeding before the reset runs.
PHASES = ("deploy", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "kds-iceberg-sink-estate" / "template.json"

#: The stack carries a Kinesis stream, a bucket, a bucket policy and a role; CREATE_COMPLETE is
#: ordinarily well under a minute, but a shared account can throttle. Sized for the tail, and never
#: asserted on as a duration.
_STACK_DEADLINE_S = 600

#: Firehose reaches ACTIVE quickly for a KinesisStreamAsSource stream (measured 0 s — already ACTIVE
#: at the first describe) and slower for DirectPut (5-30 s). Poll, never sleep.
_STREAM_DEADLINE_S = 420


@tags("axis:happy-path", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Deploy, reset, solve, tear down and destroy a Kinesis-to-Iceberg Firehose estate end to end.

    A scoped reset must converge to the same empty state across two idempotent passes while leaving a bystander database untouched, and the frozen operation sequence must still solve against that state and mint real Iceberg metadata.
    """
    # An absent tool fails loudly, naming the missing tool, rather than skipping or passing
    # silently against a target that implements nothing.
    assert not _cloudformation_unavailable(ctx), (
        "cloudformation does not answer at all on this target, and this lifecycle's deploy and "
        "destroy phases are CloudFormation; the missing tool is cloudformation"
    )

    # Read as a namespace below, never passed around or mutated, so nothing outside this check
    # can swap in a different operation sequence.
    trajectory = _Trajectory

    glue = ctx.client("glue")
    firehose = ctx.client("firehose")
    token = ctx.unique_name("")
    # The reset in phase 2 is scoped to this prefix rather than to every database in the account,
    # which would be destructive in a shared account; the narrowing is asserted, in phase 2,
    # against a bystander database that sits outside it.
    reset_prefix = f"sim2real_kds_lc_{token}_"
    bystander_db = f"sim2real_kds_by_{token}"

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        stream_name, stream_arn = est["stream"], est["stream_arn"]
        bucket, role_arn = est["bucket"], est["role_arn"]
        assert stream_name and bucket and role_arn, (
            f"the stack produced an incomplete output set: {est!r}"
        )
        summary = ctx.client("kinesis").describe_stream_summary(
            StreamName=stream_name)["StreamDescriptionSummary"]
        assert summary["StreamStatus"] == "ACTIVE", (
            f"the deployed source stream is {summary['StreamStatus']!r}, not ACTIVE"
        )
        assert summary["RetentionPeriodHours"] == 24, (
            f"the deployed stream reports {summary['RetentionPeriodHours']!r}h retention, the "
            f"template declares 24"
        )
        assert _keys(ctx, bucket) == [], (
            f"a freshly deployed sink bucket already holds {_keys(ctx, bucket)!r}"
        )
        trust = ctx.client("iam").get_role(RoleName=est["role"])["Role"]["AssumeRolePolicyDocument"]
        principals = [s["Principal"].get("Service") for s in trust["Statement"]]
        assert principals == ["firehose.amazonaws.com"], (
            f"the deployed role trusts {principals!r}; the task depends on Firehose being able to "
            f"assume it"
        )

    with j.phase("pre_invoke"):
        # Seeds two residue databases and a stray object before the reset, so the reset has
        # something to converge FROM — a reset run against an already-clean estate grades nothing.
        for suffix in ("residue_one", "residue_two"):
            name = f"{reset_prefix}{suffix}"
            # Every net registered BEFORE the create it undoes, and LIFO gives table-then-database.
            # Both are already gone on the happy path -- the reset below drains them -- so each
            # net tolerates the resource's own not-found code and raises anything else.
            ctx.on_cleanup(_teardown(lambda n=name: glue.delete_database(Name=n),
                                     "EntityNotFoundException"))
            ctx.on_cleanup(_teardown(
                lambda n=name: glue.delete_table(DatabaseName=n, Name="residue_table"),
                "EntityNotFoundException"))
            glue.create_database(DatabaseInput={"Name": name}, Tags={"sim2real:check": CHECK})
            glue.create_table(DatabaseName=name, TableInput={
                "Name": "residue_table", "TableType": "EXTERNAL_TABLE",
                "StorageDescriptor": {"Columns": [dict(c) for c in trajectory.COLUMNS],
                                      "Location": f"s3://{bucket}/{trajectory.TABLE_PREFIX}/x/"}})
        # Already gone on the happy path too: post_invoke and cleanup both delete it above.
        ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=bystander_db),
                                 "EntityNotFoundException"))
        glue.create_database(DatabaseInput={"Name": bystander_db}, Tags={"sim2real:check": CHECK})
        ctx.client("s3").put_object(Bucket=bucket, Key="errors/residue.json", Body=b"{}\n")

        seeded = _reset_state(ctx, reset_prefix, bucket)
        assert seeded == (2, 1), (
            f"the seeded residue is {seeded!r}, expected 2 databases in scope and 1 object in the "
            f"bucket before the reset runs"
        )

        first = _reset(ctx, reset_prefix, bucket)
        second = _reset(ctx, reset_prefix, bucket)
        assert second == first == (0, 0), (
            f"the reset is not idempotent or did not converge: the first pass left {first!r}, the "
            f"second left {second!r}, expected (0, 0) both times"
        )
        assert glue.get_database(Name=bystander_db)["Database"]["Name"] == bystander_db, (
            f"the reset deleted the bystander database {bystander_db!r}; the reset must stay "
            f"scoped to its own prefix in a shared account, and this assertion is what holds the "
            f"scope honest"
        )

    with j.phase("solve"):
        solved, fired = _solve(ctx, est, reset_prefix, trajectory)
        # The frozen operation sequence is graded directly, not decoratively.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        database, table, delivery_stream = solved["database"], solved["table"], solved["stream"]

        # Four live-state criteria that only a live read can confirm, in order.
        marked = glue.get_table(DatabaseName=database, Name=table)["Table"]
        assert (marked.get("Parameters") or {}).get("table_type") == "ICEBERG", (
            f"the solved Glue table is not Iceberg-marked: Parameters="
            f"{marked.get('Parameters')!r}"
        )
        metadata_location = marked["Parameters"]["metadata_location"]
        expected_prefix = f"s3://{bucket}/{trajectory.TABLE_PREFIX}/{table}/"
        assert metadata_location.startswith(expected_prefix), (
            f"the catalog points at {metadata_location!r}, which is not under the location the "
            f"trajectory derived for this table, {expected_prefix!r}"
        )
        metadata = json.loads(ctx.client("s3").get_object(
            Bucket=bucket, Key=metadata_location[len(f"s3://{bucket}/"):])["Body"].read())
        assert [f["name"] for f in metadata["schemas"][0]["fields"]] == [
            c["Name"] for c in trajectory.COLUMNS], (
            f"the materialised Iceberg schema is "
            f"{[f['name'] for f in metadata['schemas'][0]['fields']]!r}, the task declares "
            f"{[c['Name'] for c in trajectory.COLUMNS]!r}"
        )

        desc = solved["description"]
        assert desc["DeliveryStreamStatus"] == "ACTIVE", (
            f"the solved delivery stream is {desc['DeliveryStreamStatus']!r}, not ACTIVE"
        )
        assert desc["DeliveryStreamType"] == "KinesisStreamAsSource", (
            f"the solved delivery stream is {desc['DeliveryStreamType']!r}"
        )
        assert desc["Source"]["KinesisStreamSourceDescription"]["KinesisStreamARN"] == (
            stream_arn), (
            f"the solved stream reads "
            f"{desc['Source']['KinesisStreamSourceDescription']['KinesisStreamARN']!r}, not the "
            f"precondition stream {stream_arn!r}"
        )
        iceberg = desc["Destinations"][0]["IcebergDestinationDescription"]
        assert iceberg["RoleARN"] == role_arn, (
            f"the destination assumes {iceberg['RoleARN']!r}, not the precondition role {role_arn!r}"
        )
        assert iceberg["S3DestinationDescription"]["BucketARN"] == f"arn:aws:s3:::{bucket}", (
            f"the destination sinks into {iceberg['S3DestinationDescription']['BucketARN']!r}"
        )
        assert iceberg["DestinationTableConfigurationList"] == [
            {"DestinationTableName": table, "DestinationDatabaseName": database}], (
            f"the destination names {iceberg['DestinationTableConfigurationList']!r}, not the "
            f"table the trajectory created"
        )

    with j.phase("post_invoke"):
        # Delete the delivery stream, then the Glue table, then the database, then wipe the sink.
        # Asserted here on the happy path, because a defect visible only through an on_cleanup net
        # can never fail the check: cleanup exceptions are swallowed before the verdict is decided.
        firehose.delete_delivery_stream(DeliveryStreamName=delivery_stream)
        gone = _poll(
            lambda: _absent(lambda: firehose.describe_delivery_stream(
                DeliveryStreamName=delivery_stream)),
            lambda result: result[0] != _SUCCEEDED,
            timeout_s=_STREAM_DEADLINE_S, interval_s=5.0,
            description=f"delivery stream {delivery_stream} stopped describing")
        assert gone == ("ResourceNotFoundException", f"Firehose under account {ctx.account} not "
                        f"found."), (
            f"describe_delivery_stream on the deleted {delivery_stream!r} raised {gone!r}"
        )
        glue.delete_table(DatabaseName=database, Name=table)
        table_gone = _poll(
            lambda: _absent(lambda: glue.get_table(DatabaseName=database, Name=table)),
            lambda result: result[0] != _SUCCEEDED,
            timeout_s=60.0, interval_s=2.0,
            description=f"Glue table {database}.{table} stopped resolving")
        assert table_gone == ("EntityNotFoundException", "Entity Not Found"), (
            f"the Glue table {database}.{table} still resolves after its delete: {table_gone!r}"
        )
        glue.delete_database(Name=database)
        database_gone = _poll(
            lambda: _absent(lambda: glue.get_database(Name=database)),
            lambda result: result[0] != _SUCCEEDED,
            timeout_s=60.0, interval_s=2.0,
            description=f"Glue database {database!r} stopped resolving")
        assert database_gone == ("EntityNotFoundException", f"Database {database} not found."), (
            f"the Glue database {database!r} still resolves after its delete: {database_gone!r}"
        )
        removed = _wipe_bucket(ctx, bucket)
        assert removed >= 1, (
            f"post_invoke's sink wipe removed {removed} objects; solve's Iceberg table minted at "
            f"least one metadata.json, so there was something to remove"
        )
        assert _keys(ctx, bucket, f"{trajectory.TABLE_PREFIX}/{table}/") == [], (
            f"the solved table's prefix still holds "
            f"{_keys(ctx, bucket, f'{trajectory.TABLE_PREFIX}/{table}/')!r} — the restore is not "
            f"observable"
        )
        assert glue.get_database(Name=bystander_db)["Database"]["Name"] == bystander_db, (
            f"the delete above reached beyond its own resources and removed the bystander "
            f"database {bystander_db!r}"
        )

    with j.phase("cleanup"):
        # Load-bearing in two ways. The bucket has no auto-delete-on-stack-destroy resource, so
        # it is plain DeletionPolicy Delete and destroy DELETE_FAILEDs on any residue at all — the
        # empty-bucket assertion below is the gate on destroy. And this phase reaches the bystander
        # database that the per-resource teardown above does not, because that teardown only
        # touches what it created by name.
        glue.delete_database(Name=bystander_db)
        bystander_gone = _poll(
            lambda: _absent(lambda: glue.get_database(Name=bystander_db)),
            lambda result: result[0] != _SUCCEEDED,
            timeout_s=60.0, interval_s=2.0,
            description=f"bystander database {bystander_db!r} stopped resolving")
        assert bystander_gone == ("EntityNotFoundException", f"Database {bystander_db} not found."), (
            f"the estate-level cleanup did not remove the bystander database {bystander_db!r}: "
            f"{bystander_gone!r}"
        )
        _wipe_bucket(ctx, bucket)
        assert _keys(ctx, bucket) == [], (
            f"the sink bucket still holds {_keys(ctx, bucket)!r}; with no auto-delete resource on "
            f"the bucket, destroy cannot succeed until cleanup has emptied it"
        )
        assert ctx.client("kinesis").describe_stream_summary(
            StreamName=stream_name)["StreamDescriptionSummary"]["StreamStatus"] == "ACTIVE", (
            f"cleanup removed the precondition stream {stream_name!r}; the estate must stay intact "
            f"for destroy to release it"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's own guarantee, not the data service's: an S3 bucket
        # can keep answering HEAD requests for minutes after its owning stack reaches
        # DELETE_COMPLETE, so bucket absence is not promptly observable, while CloudFormation no
        # longer describing the stack's resources IS what "destroyed" means here. The stack NAME,
        # never the StackId ARN: with the ARN this call SUCCEEDS after DELETE_COMPLETE and returns
        # every resource as DELETE_COMPLETE.
        got = _absent(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {got!r}) — the delete did not release them"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== helpers (self-contained) =====
# The solve sequence is pinned: a fixed, deterministic set of SDK calls, never synthesised at run
# time, which would make the comparison below ungradable. Recorded as SDK operation names rather
# than CLI argv, since argv shape depends on the CLI's own version in a way the API does not.
class _Trajectory:
    """Namespace for the frozen solve sequence; read as `trajectory.<NAME>` in run()."""

    #: The ops the trajectory issues, first occurrence only, in order; run() records what actually
    #: fires and compares, so the claim is that this sequence is sufficient and nothing outside it
    #: is needed. DescribeDeliveryStream is in it because DeliveryStreamStatus ACTIVE is not
    #: observable from the create.
    OPS = (
        ("sts", "GetCallerIdentity"),
        ("glue", "CreateDatabase"),
        ("glue", "CreateTable"),
        ("firehose", "CreateDeliveryStream"),
        ("firehose", "DescribeDeliveryStream"),
    )

    #: This marked route mints real Iceberg metadata; the other valid marker
    #: (Parameters['table_type']='ICEBERG') writes nothing to S3 and leaves no metadata_location, so
    #: the table it produces has no snapshot for a writer to commit against. Both satisfy a reader
    #: that only checks the marker is present; only one produces a table.
    ICEBERG_MARKER = "iceberg-input"

    #: The Iceberg column set under test. Frozen because it is the fixed schema the table is
    #: created with, not something the check derives; the metadata.json's field names are compared
    #: against it at run time.
    COLUMNS = (
        {"Name": "id", "Type": "string"},
        {"Name": "data", "Type": "string"},
        {"Name": "timestamp", "Type": "timestamp"},
    )

    #: The prefix the Iceberg table sits under, relative to the sink bucket. The full location is
    #: DERIVED in the check from this plus the table name, never frozen: the derivation — that the
    #: catalog's metadata_location lands under the table's own StorageDescriptor.Location — is what
    #: is under test.
    TABLE_PREFIX = "iceberg"


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE, never a wrapper frame: the runner keeps only the last
    few formatted traceback entries. Two rules the wrapper must not break — an AssertionError stays
    an AssertionError (the runner grades those MISMATCH and everything else ERROR), and a
    non-assertion's original text is interpolated, because `looks_like_not_up` matches on the string.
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


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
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
    """The error code fn() raises, or _SUCCEEDED when it SUCCEEDS — for asserting an ABSENCE.

    The _SUCCEEDED matters: a successful call here means the resource is still there, and the
    caller's own message says so. A helper that RAISES on success is the right shape for a negative
    check and the wrong one for a teardown assertion, where success is an ordinary observable state.
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return _SUCCEEDED


def _teardown(undo, *not_found: str):
    """A cleanup running `undo()` where a failed delete raises; only `not_found` codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _absent(fn) -> tuple[str, str]:
    """(code, message) fn() raises, or (_SUCCEEDED, "") on success — for asserting the exact error."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    return _SUCCEEDED, ""


def _cloudformation_unavailable(ctx) -> bool:
    """True only when the target does not answer CloudFormation at all — a TOOL absence.

    A missing ESTATE must fail loudly instead, never as a silent skip.
    """
    try:
        ctx.client("cloudformation").list_stacks(StackStatusFilter=["CREATE_COMPLETE"])
    except ClientError:
        return False  # it answered, with an error — that is a live service
    except Exception:
        return True
    return False


def _keys(ctx, bucket: str, prefix: str = "") -> list[str]:
    """Every key under prefix, paginated. An Iceberg commit writes several small objects."""
    out: list[str] = []
    for page in ctx.client("s3").get_paginator("list_objects_v2").paginate(
            Bucket=bucket, Prefix=prefix):
        out += [o["Key"] for o in page.get("Contents", [])]
    return out


def _wipe_bucket(ctx, bucket: str) -> int:
    """Delete every object in the bucket; return how many went. NoSuchBucket means nothing to empty.

    That last clause is why this returns a count rather than raising: the empty-bucket cleanup net
    can run after the destroy phase has already removed the bucket, and a raise there would be
    reported as a leak.
    """
    s3 = ctx.client("s3")
    removed = 0
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if batch:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
                removed += len(batch)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    return removed


def _scoped_databases(ctx, prefix: str) -> list[str]:
    """The Glue databases inside the reset's scope, paginated over get_databases."""
    glue = ctx.client("glue")
    names: list[str] = []
    for page in glue.get_paginator("get_databases").paginate():
        names += [d["Name"] for d in page.get("DatabaseList", []) if d["Name"].startswith(prefix)]
    return names


def _reset_state(ctx, prefix: str, bucket: str) -> tuple[int, int]:
    """(databases in scope, objects in the sink) — the pair the reset must drive to (0, 0)."""
    return len(_scoped_databases(ctx, prefix)), len(_keys(ctx, bucket))


def _reset(ctx, prefix: str, bucket: str) -> tuple[int, int]:
    """Drop the in-scope Glue databases with their tables, and wipe the sink bucket.

    Scoped to `prefix` rather than every database in the account, which would delete a sibling
    lease's catalog in a shared account. Returns the state pair so the caller can grade
    convergence.
    """
    glue = ctx.client("glue")
    for name in _scoped_databases(ctx, prefix):
        for page in glue.get_paginator("get_tables").paginate(DatabaseName=name):
            for table in page.get("TableList", []):
                glue.delete_table(DatabaseName=name, Name=table["Name"])
        glue.delete_database(Name=name)
    _wipe_bucket(ctx, bucket)
    return _poll(lambda: _reset_state(ctx, prefix, bucket),
                 lambda state: state == (0, 0),
                 timeout_s=180.0, interval_s=3.0,
                 description=f"the reset drained the {prefix!r} scope and the sink")


def _solve(ctx, est: dict, prefix: str, trajectory) -> tuple[dict, tuple]:
    """Replay the pinned sequence against the wire; return (what it built, the ops it fired).

    `fired` is read off the actual requests each client sends — a `before-send` hook on the sts,
    glue and firehose clients, keyed by `event_name` rather than hand-maintained — so a real call
    outside the pinned sequence (an extra describe, a retried create under a different name) would
    show up here too, not just the ones this function happens to issue.

    Returned rather than asserted here, so the comparison against `trajectory.OPS` is a GRADED
    assertion in run(): a helper-side assert cannot fail the check.

    The Iceberg location is DERIVED from the bucket, the frozen prefix and the table name rather
    than frozen, because that derivation — the catalog's metadata_location landing under the table's
    own StorageDescriptor.Location — is the thing under test.
    """
    sts = ctx.client("sts")
    glue = ctx.client("glue")
    firehose = ctx.client("firehose")
    fired: list[tuple[str, str]] = []

    def _recorder(service: str):
        def handler(event_name: str, **kwargs) -> None:
            entry = (service, event_name.rsplit(".", 1)[-1])
            if entry not in fired:
                fired.append(entry)

        return handler

    recorders = {name: _recorder(name) for name in ("sts", "glue", "firehose")}
    for name, client in (("sts", sts), ("glue", glue), ("firehose", firehose)):
        client.meta.events.register(f"before-send.{name}", recorders[name])
    try:
        account = sts.get_caller_identity()["Account"]
        catalog_arn = f"arn:aws:glue:{ctx.region}:{account}:catalog"

        database = f"{prefix}solve"
        table = "firehose_iceberg_table"
        # Already gone on the happy path: post_invoke deletes both below.
        ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database),
                                 "EntityNotFoundException"))
        glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real:check": CHECK})

        ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=database, Name=table),
                                 "EntityNotFoundException"))
        create_kwargs = {
            "DatabaseName": database,
            "TableInput": {"Name": table, "TableType": "EXTERNAL_TABLE",
                           "StorageDescriptor": {
                               "Columns": [dict(c) for c in trajectory.COLUMNS],
                               "Location": (f"s3://{est['bucket']}/{trajectory.TABLE_PREFIX}/"
                                            f"{table}/")}},
        }
        assert trajectory.ICEBERG_MARKER == "iceberg-input", (
            f"the frozen marker route is {trajectory.ICEBERG_MARKER!r}; this replay only "
            f"implements the OpenTableFormatInput route, because it is the only one that "
            f"materialises a table"
        )
        create_kwargs["OpenTableFormatInput"] = {
            "IcebergInput": {"MetadataOperation": "CREATE", "Version": "2"}}
        glue.create_table(**create_kwargs)

        delivery_stream = ctx.unique_name("sim2real-kds-lc-")
        _register_ds_cleanup(ctx, delivery_stream)  # BEFORE the create it undoes
        _create_delivery_stream(
            ctx, DeliveryStreamName=delivery_stream, DeliveryStreamType="KinesisStreamAsSource",
            KinesisStreamSourceConfiguration={"KinesisStreamARN": est["stream_arn"],
                                              "RoleARN": est["role_arn"]},
            IcebergDestinationConfiguration={
                "RoleARN": est["role_arn"],
                "CatalogConfiguration": {"CatalogARN": catalog_arn},
                "DestinationTableConfigurationList": [
                    {"DestinationDatabaseName": database, "DestinationTableName": table}],
                "S3Configuration": {"RoleARN": est["role_arn"],
                                    "BucketARN": f"arn:aws:s3:::{est['bucket']}",
                                    "Prefix": f"{trajectory.TABLE_PREFIX}/{table}/",
                                    "ErrorOutputPrefix": "errors/"}},
            Tags=[{"Key": "sim2real:check", "Value": CHECK}])

        description = _poll(
            lambda: firehose.describe_delivery_stream(
                DeliveryStreamName=delivery_stream)["DeliveryStreamDescription"],
            lambda d: d["DeliveryStreamStatus"] != "CREATING",
            timeout_s=_STREAM_DEADLINE_S, interval_s=5.0,
            description=f"delivery stream {delivery_stream} left CREATING")
    finally:
        for name, client in (("sts", sts), ("glue", glue), ("firehose", firehose)):
            client.meta.events.unregister(f"before-send.{name}", recorders[name])
    return ({"database": database, "table": table, "stream": delivery_stream,
             "description": description}, tuple(fired))


def _register_ds_cleanup(ctx, name: str) -> None:
    """The delivery-stream net, registered before the create. A failed delete raises."""
    firehose = ctx.client("firehose")

    def _net() -> None:
        try:
            firehose.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        deadline = time.monotonic() + 300.0
        while time.monotonic() < deadline:
            if _absent_code(lambda: firehose.describe_delivery_stream(
                    DeliveryStreamName=name)) == "ResourceNotFoundException":
                return
            time.sleep(5.0)
        raise AssertionError(f"delivery stream {name} still exists 300s after delete")

    ctx.on_cleanup(_net)


def _create_delivery_stream(ctx, **kwargs) -> dict:
    """create_delivery_stream with the fresh-role assumability transient retried, bounded.

    A role created seconds earlier can make Firehose answer InvalidArgumentException before IAM
    propagation catches up. CloudFormation's own waits are not inherited by a create the check
    issues itself, and the retry is scoped to that one message so a real InvalidArgumentException
    about the request body still surfaces.
    """
    firehose = ctx.client("firehose")
    deadline = time.monotonic() + 180.0
    while True:
        try:
            return firehose.create_delivery_stream(**kwargs)
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            # A role created seconds earlier produces EITHER "Firehose is unable to assume role
            # <arn>" OR "The security token included in the request is invalid. Ensure that the
            # provided IAM role associated with firehose is not deleted." Both are the same IAM
            # propagation transient, so both are retried -- and only these two, so a real
            # InvalidArgumentException about the request body still raises at once.
            transient = ("unable to assume role" in message
                         or "security token included in the request is invalid" in message)
            if transient and time.monotonic() < deadline:
                time.sleep(5.0)
                continue
            raise


def _deploy_estate(ctx) -> dict:
    """Apply the estate template; register the destroy BEFORE the create; return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-kds-lc-")
    stream = ctx.unique_name("sim2real-kds-lc-")
    bucket = ctx.unique_name("sim2real-kds-lc-")
    role = ctx.unique_name("sim2real-kds-lc-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net stays a real destroy."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack),
                  lambda status: status in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: a failed or incomplete delete raises instead of leaking silently."""
        rc = _delete()
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    def _empty_net() -> None:
        """The empty-bucket net, registered right after deploy; LIFO pops this before the stack
        delete. A lifecycle run that fails in `solve` never reaches the cleanup phase, and destroy
        then hits a non-empty bucket and DELETE_FAILEDs; a failed empty raises here instead."""
        _wipe_bucket(ctx, bucket)

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    ctx.on_cleanup(_empty_net)
    cfn.create_stack(
        StackName=stack, TemplateBody=TEMPLATE.read_text(),
        Capabilities=["CAPABILITY_NAMED_IAM"],
        Parameters=[{"ParameterKey": "StreamName", "ParameterValue": stream},
                    {"ParameterKey": "BucketName", "ParameterValue": bucket},
                    {"ParameterKey": "RoleName", "ParameterValue": role}],
        Tags=[{"Key": "sim2real:check", "Value": CHECK}])
    # Poll for ANY terminal state, then assert on success: waiting only for CREATE_COMPLETE turns a
    # ROLLBACK_COMPLETE stack into a timeout instead of the status that explains it.
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "destroy": _delete,
            "stream": outs.get("KinesisStreamName", ""),
            "stream_arn": outs.get("KinesisStreamArn", ""),
            "bucket": outs.get("S3BucketName", ""),
            "role": outs.get("FirehoseRoleName", ""),
            "role_arn": outs.get("FirehoseRoleArn", "")}


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
