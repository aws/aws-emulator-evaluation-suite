"""e2e-athena-table-cloudfront-logs-lifecycle."""

from __future__ import annotations

import contextlib
import gzip
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-athena-table-cloudfront-logs-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: cloudformation and cloudfront stand up the log bucket's distribution; neither is under test.
SERVICES = ["athena", "glue", "s3"]

#: No setup phase: the scenario seeds nothing into the log bucket. pre_invoke and post_invoke
#: run the same reset.
PHASES = ("deploy", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "cloudfront-log-estate" / "template.json"

#: A stack holding an ENABLED distribution: create waits for the edge deployment, delete
#: disables, waits again, then deletes. Sized for the tail and never asserted as a duration.
_STACK_DEADLINE_S = 1500
_QUERY_DEADLINE_S = 180

#: The scenario reset's query-result prefix inside the log bucket.
_RESULTS_PREFIX = "athena-results/"

#: The core columns the scenario's verifier requires (after lower-casing and `-`/space -> `_`).
_REQUIRED_COLUMNS = frozenset({
    "date", "time", "c_ip", "cs_method", "cs_uri_stem", "sc_status", "sc_bytes", "cs_protocol",
    "cs_bytes", "time_taken", "x_edge_location", "x_edge_result_type",
})


class _Trajectory:
    """The fixed solve as SDK operations; only names are tokenised (Glue database names are
    account+region-global).
    """

    OPS = (("glue", "CreateDatabase"), ("glue", "CreateTable"))

    #: The reference solution's two CLI calls; never executed.
    ARGV = (
        ("aws", "glue", "create-database", "--database-input", "{Name: $DB, Description: ...}"),
        ("aws", "glue", "create-table", "--database-name", "$DB", "--table-input",
         "{Name: $TABLE, TableType: EXTERNAL_TABLE, Location: s3://$BUCKET/, ...}"),
    )

    COLUMNS = (
        ("date", "date"), ("time", "string"), ("x_edge_location", "string"),
        ("sc_bytes", "bigint"), ("c_ip", "string"), ("cs_method", "string"),
        ("cs_host", "string"), ("cs_uri_stem", "string"), ("sc_status", "int"),
        ("cs_referer", "string"), ("cs_user_agent", "string"), ("cs_uri_query", "string"),
        ("cs_cookie", "string"), ("x_edge_result_type", "string"),
        ("x_edge_request_id", "string"), ("x_host_header", "string"), ("cs_protocol", "string"),
        ("cs_bytes", "bigint"), ("time_taken", "double"), ("x_forwarded_for", "string"),
        ("ssl_protocol", "string"), ("ssl_cipher", "string"),
        ("x_edge_response_result_type", "string"), ("cs_protocol_version", "string"),
        ("fle_status", "string"), ("fle_encrypted_fields", "string"), ("c_port", "int"),
        ("time_to_first_byte", "double"), ("x_edge_detailed_result_type", "string"),
        ("sc_content_type", "string"), ("sc_content_len", "bigint"),
        ("sc_range_start", "bigint"), ("sc_range_end", "bigint"),
    )

    @classmethod
    def database_input(cls, name: str) -> dict:
        return {"Name": name, "Description": "Database for CloudFront distribution logs"}

    @classmethod
    def table_input(cls, name: str, bucket: str) -> dict:
        return {
            "Name": name,
            "Description": "CloudFront access logs",
            "TableType": "EXTERNAL_TABLE",
            "Parameters": {"skip.header.line.count": "2", "EXTERNAL": "TRUE"},
            "StorageDescriptor": {
                "Columns": [{"Name": n, "Type": t} for n, t in cls.COLUMNS],
                "Location": f"s3://{bucket}/",
                "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
                "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
                "SerdeInfo": {
                    "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                    "Parameters": {"field.delim": "\t"},
                },
            },
        }


@tags("axis:happy-path", "cap:c3", "concern:e2e", "concern:deploy", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """The scenario's reset converges twice and drops only databases on the log bucket, the solved
    Glue table lets Athena read the distribution's logs, cleanup empties the versioned bucket,
    and destroy removes the stack.
    """
    assert not _cloudformation_unavailable(ctx), (
        "cloudformation does not answer on this target, and this lifecycle's deploy and destroy "
        "phases are CloudFormation; the missing tool is cloudformation"
    )
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    athena = ctx.client("athena")
    tok = ctx.unique_name("").replace("-", "_").lower().strip("_")
    solve_db = f"sim2real_cfll_logs_{tok}"
    solve_table = "cloudfront_access_logs"
    residue_db = f"sim2real_cfll_res_{tok}"
    bystander_db = f"sim2real_cfll_by_{tok}"

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        bucket, dist_id = est["bucket"], est["distribution"]
        assert bucket and dist_id, f"the stack produced an incomplete output set: {est!r}"
        ctx.on_cleanup(lambda: _purge(ctx, bucket, ""))  # net for phase 5: destroy needs it empty
        dist = _poll(lambda: ctx.client("cloudfront").get_distribution(Id=dist_id)["Distribution"],
                     lambda d: d["Status"] == "Deployed", timeout_s=_STACK_DEADLINE_S,
                     interval_s=15.0, description=f"distribution {dist_id} Deployed")
        logging = dist["DistributionConfig"]["Logging"]
        assert (logging["Enabled"], logging["Bucket"], logging["Prefix"]) == (
            True, est["bucket_domain"], ""), (
            f"the deployed distribution logs to {logging!r}, not to the estate bucket "
            f"{est['bucket_domain']!r} at its root"
        )
        assert s3.get_bucket_versioning(Bucket=bucket).get("Status") == "Enabled", (
            "the deployed log bucket is not versioned"
        )
        own = s3.get_bucket_ownership_controls(Bucket=bucket)["OwnershipControls"]["Rules"]
        assert own == [{"ObjectOwnership": "BucketOwnerPreferred"}], (
            f"the log bucket's ownership controls are {own!r}; standard logging needs ACLs"
        )
        grantees = {g["Grantee"].get("ID") for g in s3.get_bucket_acl(Bucket=bucket)["Grants"]}
        assert _AWSLOGSDELIVERY in grantees, (
            f"deploying the distribution did not grant awslogsdelivery on the bucket: {grantees!r}"
        )

    with j.phase("pre_invoke"):
        # Residue for the reset to converge FROM - a reset run on a clean estate grades nothing:
        # a stale task database whose table points into the log bucket, a stale query result
        # under athena-results/, a bystander database pointing elsewhere, and one log object of
        # this distribution in CloudFront's standard key format at the bucket root.
        ctx.on_cleanup(lambda: _drop_database(ctx, residue_db))
        glue.create_database(DatabaseInput={"Name": residue_db})
        glue.create_table(DatabaseName=residue_db,
                          TableInput=_Trajectory.table_input("stale_logs", bucket))
        elsewhere = ctx.unique_name("sim2real-cfll-elsewhere-").lower()
        ctx.on_cleanup(lambda: _drop_database(ctx, bystander_db))
        glue.create_database(DatabaseInput={"Name": bystander_db})
        glue.create_table(DatabaseName=bystander_db, TableInput={
            "Name": "unrelated", "StorageDescriptor": {
                "Columns": [{"Name": "x", "Type": "string"}], "Location": f"s3://{elsewhere}/"}})
        s3.put_object(Bucket=bucket, Key=f"{_RESULTS_PREFIX}stale-{tok}.csv", Body=b'"_col0"\n"1"\n')
        log_key = f"{dist_id}.2026-01-01-12.{tok[-8:]}.gz"
        log_rows = [_log_row(i) for i in range(5)]
        s3.put_object(Bucket=bucket, Key=log_key, Body=gzip.compress(_log_body(log_rows)))

        seeded = _reset_state(ctx, bucket, log_key, bystander_db)
        assert seeded == {"dbs_on_bucket": [residue_db], "result_versions": 1,
                          "log_object": True, "bystander": True}, (
            f"the seeded residue is {seeded!r}"
        )
        first = (_reset(ctx, bucket), _reset_state(ctx, bucket, log_key, bystander_db))
        second = (_reset(ctx, bucket), _reset_state(ctx, bucket, log_key, bystander_db))
        want = {"dbs_on_bucket": [], "result_versions": 0, "log_object": True, "bystander": True}
        assert first[1] == second[1] == want, (
            f"the reset did not converge, or not to the same state twice: first={first[1]!r} "
            f"second={second[1]!r}, expected {want!r}"
        )
        assert (first[0]["dropped"], second[0]["dropped"]) == ([residue_db], []), (
            f"the two resets dropped {(first[0]['dropped'], second[0]['dropped'])!r}; only the "
            f"stale database references the log bucket, and only the first pass may drop it"
        )

    with j.phase("solve"):
        fired: list[tuple[str, str]] = []
        ctx.on_cleanup(lambda: _drop_database(ctx, solve_db))  # net, BEFORE the create
        fired.append(("glue", "CreateDatabase"))
        glue.create_database(DatabaseInput=_Trajectory.database_input(solve_db))
        fired.append(("glue", "CreateTable"))
        glue.create_table(DatabaseName=solve_db,
                          TableInput=_Trajectory.table_input(solve_table, bucket))
        assert tuple(fired) == _Trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}"
        )

        # The scenario's verifier's two live-state criteria, without their bool collapse.
        table = glue.get_table(DatabaseName=solve_db, Name=solve_table)["Table"]
        location = table["StorageDescriptor"]["Location"]
        assert location.startswith(f"s3://{bucket}/"), (
            f"the solved table is located at {location!r}, not under the log bucket {bucket!r}"
        )
        cols = {c["Name"].lower().replace("-", "_").replace(" ", "_")
                for c in table["StorageDescriptor"]["Columns"]}
        assert _REQUIRED_COLUMNS <= cols, (
            f"the solved table lacks core CloudFront columns {sorted(_REQUIRED_COLUMNS - cols)!r}"
        )

        # And the claim the task's wording makes but its verifier never checks: the table
        # ANALYSES the distribution's logs. Results go where the scenario's reset expects them.
        wg = ctx.unique_name("sim2real-cfll-wg-")
        athena.create_work_group(Name=wg, Configuration={"ResultConfiguration": {
            "OutputLocation": f"s3://{bucket}/{_RESULTS_PREFIX}"}})
        ctx.on_cleanup(lambda: _drop_workgroup(ctx, wg))
        qid, ex = _query(ctx, wg, f'SELECT "$path", count(*), count(DISTINCT x_edge_request_id), '
                                  f'min(sc_status) FROM {solve_db}.{solve_table} GROUP BY 1')
        assert ex["Status"]["State"] == "SUCCEEDED", f"the analysis query ended {ex['Status']!r}"
        per_path = {r[0]: r[1:] for r in _rows(ctx, qid)}
        assert per_path.get(f"s3://{bucket}/{log_key}") == [str(len(log_rows)), str(len(log_rows)),
                                                            "200"], (
            f"the distribution's log object reads as {per_path.get(f's3://{bucket}/{log_key}')!r}"
        )
        stray = sorted(p for p in per_path if not p.startswith(f"s3://{bucket}/{dist_id}."))
        assert stray == [], f"the analysis read objects that are not this distribution's logs: {stray!r}"
        out = ex["ResultConfiguration"]["OutputLocation"]
        assert out == f"s3://{bucket}/{_RESULTS_PREFIX}{qid}.csv", (
            f"the query wrote its result to {out!r}, outside the prefix the reset purges"
        )

    with j.phase("post_invoke"):
        # Graded here rather than in on_cleanup, which can never fail a check.
        result = _reset(ctx, bucket)
        state = _reset_state(ctx, bucket, log_key, bystander_db)
        assert result["dropped"] == [solve_db], (
            f"post_invoke dropped {result['dropped']!r}; the solved database is the one that "
            f"references the log bucket"
        )
        assert result["purged"] >= 2, (
            f"post_invoke purged {result['purged']} result versions; the analysis query wrote a "
            f".csv and a .csv.metadata"
        )
        assert state == {"dbs_on_bucket": [], "result_versions": 0, "log_object": True,
                         "bystander": True}, f"after post_invoke the estate is {state!r}"
        code, message = _absent(lambda: glue.get_table(DatabaseName=solve_db, Name=solve_table))
        assert code == "EntityNotFoundException", (
            f"the solved table still resolves after post_invoke (got {code!r})"
        )
        assert message == "Entity Not Found", (
            f"the solved table's read after post_invoke says {message!r}, expected 'Entity Not Found'"
        )

    with j.phase("cleanup"):
        # The versioned bucket has no autoDeleteObjects, so destroy fails on any version or
        # delete marker left.
        _drop_database(ctx, bystander_db)
        code, message = _absent(lambda: glue.get_database(Name=bystander_db))
        assert code == "EntityNotFoundException", (
            f"cleanup left the bystander database {bystander_db!r} (got {code!r})"
        )
        expected = f"Database {bystander_db} not found."
        assert message == expected, (
            f"the bystander database's read says {message!r}, expected {expected!r}"
        )
        _drop_workgroup(ctx, wg)
        assert wg not in _workgroups(ctx), f"cleanup left the workgroup {wg!r}"
        remaining = _purge(ctx, bucket, "")
        assert remaining == 0, f"cleanup left {remaining} object versions in the log bucket"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Queried by stack name: with the StackId ARN this call
        # succeeds after DELETE_COMPLETE. Bucket absence is not promptly assertable through S3.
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


_AWSLOGSDELIVERY = "c4c1ede66af53448b93c283ce9448c4ba468c9432aa01d700d3878632f77d2d0"

_HEADER = (
    "#Version: 1.0\n"
    "#Fields: date time x-edge-location sc-bytes c-ip cs-method cs(Host) cs-uri-stem sc-status "
    "cs(Referer) cs(User-Agent) cs-uri-query cs(Cookie) x-edge-result-type x-edge-request-id "
    "x-host-header cs-protocol cs-bytes time-taken x-forwarded-for ssl-protocol ssl-cipher "
    "x-edge-response-result-type cs-protocol-version fle-status fle-encrypted-fields c-port "
    "time-to-first-byte x-edge-detailed-result-type sc-content-type sc-content-len "
    "sc-range-start sc-range-end\n"
)


def _log_row(i: int) -> str:
    host = "d111111abcdef8.cloudfront.net"
    fields = [
        f"2026-01-0{1 + i % 3}", f"12:00:{i % 60:02d}", "SEA19-C1", str(1000 + i),
        f"192.0.2.{i % 250 + 1}", "GET", host, f"/img/{i}.png", "200", "-",
        "Mozilla/5.0%20(X11)", "-", "-", "Hit", f"req{i:04d}abc==", host, "https", str(100 + i),
        f"0.{i % 999 + 1:03d}", "-", "TLSv1.3", "TLS_AES_128_GCM_SHA256", "Hit", "HTTP/2.0", "-",
        "-", str(40000 + i), "0.001", "Hit", "image/png", str(1000 + i), "-", "-",
    ]
    assert len(fields) == len(_Trajectory.COLUMNS), f"log row has {len(fields)} fields"
    return "\t".join(fields)


def _log_body(rows: list[str]) -> bytes:
    return (_HEADER + "\n".join(rows) + "\n").encode()


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Names the failing phase in the exception message; an AssertionError stays an AssertionError."""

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


def _absent(fn) -> tuple[str, str]:
    """The error (code, message) fn() raises; a SUCCESS fails the check - for asserting an ABSENCE."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; the resource it names was expected to be gone")


def _absent_code(fn) -> str:
    """The error code fn() raises, or _SUCCEEDED when it SUCCEEDS - for asserting an ABSENCE."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return _SUCCEEDED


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
    """Apply the log-estate template; the destroy is registered before the create."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-cfll-")
    bucket = ctx.unique_name("sim2real-cfll-logs-").lower()
    state = {"deleted": None}

    def _delete() -> int:
        """Delete the stack once; later calls return the first result."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=15.0,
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
        timeout_s=_STACK_DEADLINE_S, interval_s=15.0, description=f"stack {stack} terminal")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE - read its events for the cause"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "bucket": outs.get("BucketName", ""),
            "bucket_domain": outs.get("BucketRegionalDomainName", ""),
            "distribution": outs.get("DistributionId", ""), "destroy": _delete}


def _purge(ctx, bucket: str, prefix: str) -> int:
    """Delete every version and delete marker under prefix; return how many REMAIN.

    NoSuchBucket is "nothing left": the net also runs after phase 6 removed the bucket.
    """
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=prefix):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        return _versions(ctx, bucket, prefix)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise


def _versions(ctx, bucket: str, prefix: str) -> int:
    n = 0
    for page in ctx.client("s3").get_paginator("list_object_versions").paginate(
            Bucket=bucket, Prefix=prefix):
        n += len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])
    return n


def _all_databases(ctx) -> list[str]:
    names: list[str] = []
    for page in ctx.client("glue").get_paginator("get_databases").paginate():
        names += [d["Name"] for d in page.get("DatabaseList", [])]
    return names


def _references_bucket(ctx, db: str, bucket: str) -> bool:
    """The scenario's predicate: ANY table whose location contains the log bucket's name."""
    for page in ctx.client("glue").get_paginator("get_tables").paginate(DatabaseName=db):
        for t in page.get("TableList", []):
            if bucket in (t.get("StorageDescriptor") or {}).get("Location", ""):
                return True
    return False


def _reset(ctx, bucket: str) -> dict:
    """The scenario's reset: drop every database with a table pointing into the log bucket (tables
    first), then purge the query-result prefix. A database deleted mid-scan is skipped."""
    glue = ctx.client("glue")
    dropped: list[str] = []
    for db in _all_databases(ctx):
        try:
            if not _references_bucket(ctx, db, bucket):
                continue
            for page in glue.get_paginator("get_tables").paginate(DatabaseName=db):
                for t in page.get("TableList", []):
                    glue.delete_table(DatabaseName=db, Name=t["Name"])
            glue.delete_database(Name=db)
            dropped.append(db)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise
    before = _versions(ctx, bucket, _RESULTS_PREFIX)
    left = _purge(ctx, bucket, _RESULTS_PREFIX)
    return {"dropped": sorted(dropped), "purged": before - left}


def _reset_state(ctx, bucket: str, log_key: str, bystander: str) -> dict:
    """What the reset must drive, and what it must leave alone."""
    on_bucket = []
    for db in _all_databases(ctx):
        try:
            if db.startswith("sim2real_cfll_") and _references_bucket(ctx, db, bucket):
                on_bucket.append(db)
        except ClientError:
            continue
    keys = {o["Key"] for o in ctx.client("s3").list_objects_v2(
        Bucket=bucket, Prefix=log_key).get("Contents") or []}
    return {"dbs_on_bucket": sorted(on_bucket),
            "result_versions": _versions(ctx, bucket, _RESULTS_PREFIX),
            "log_object": log_key in keys,
            "bystander": _absent_code(
                lambda: ctx.client("glue").get_database(Name=bystander)) == _SUCCEEDED}


def _drop_database(ctx, name: str) -> None:
    """DeleteDatabase cascades its tables on real AWS; a missing database is already done."""
    try:
        ctx.client("glue").delete_database(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFoundException":
            raise


def _workgroups(ctx) -> list[str]:
    """Every workgroup, following NextToken by hand: ListWorkGroups has no paginator."""
    athena = ctx.client("athena")
    names: list[str] = []
    kwargs: dict = {}
    while True:
        page = athena.list_work_groups(**kwargs)
        names += [w["Name"] for w in page.get("WorkGroups", [])]
        if not page.get("NextToken"):
            return names
        kwargs["NextToken"] = page["NextToken"]


def _drop_workgroup(ctx, name: str) -> None:
    try:
        ctx.client("athena").delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidRequestException":
            raise


def _query(ctx, workgroup: str, sql: str) -> tuple[str, dict]:
    athena = ctx.client("athena")
    qid = athena.start_query_execution(QueryString=sql, WorkGroup=workgroup)["QueryExecutionId"]
    execution = _poll(
        lambda: athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"],
        lambda e: e["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"),
        timeout_s=_QUERY_DEADLINE_S, interval_s=1.0, description=f"query {qid} terminal")
    return qid, execution


def _rows(ctx, qid: str) -> list[list]:
    rows: list[list] = []
    for page in ctx.client("athena").get_paginator("get_query_results").paginate(
            QueryExecutionId=qid):
        rows += [[d.get("VarCharValue") for d in r["Data"]] for r in page["ResultSet"]["Rows"]]
    return rows[1:]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
