"""e2e-troubleshoot-glue-job-table-read-failure-lifecycle."""

from __future__ import annotations

import contextlib
import json
import sys
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-troubleshoot-glue-job-table-read-failure-lifecycle"

#: Both `e2e` and `lifecycle` mark the whole-task replay; the leading `deploy` makes the
#: deployments/ sibling a requirement.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services. cloudformation and logs are infrastructure OF the replay.
SERVICES = ["glue", "iam", "lakeformation", "s3"]

#: `setup` reproduces the scenario's setup script (revoke IAM_ALLOWED_PRINCIPALS on the database
#: and table, run the job once and require it to fail) and the stack's ETL script upload.
PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
#: The template omits the ETL-script BucketDeployment (the `setup` upload), the autoDeleteObjects
#: resource (the `cleanup` phase), and the account-wide LakeFormationSettings (replaced by a
#: database-scoped empty default); the table points at the stack's own bucket.
TEMPLATE = _HERE / "deployments" / "glue-job-lf-governed-table" / "template.json"

#: Stack create/delete. Measured: about 60 s each way (the IAM role is the long pole).
_STACK_DEADLINE_S = 600.0

_IAP = {"DataLakePrincipalIdentifier": "IAM_ALLOWED_PRINCIPALS"}
_LF_DATA_ADMIN = "AWSLakeFormationDataAdmin"


class _Trajectory:
    """The fixed solve for troubleshoot-glue-job-table-read-failure, as SDK operations; every
    value is derived live. CreateTableDefaultPermissions is read via GetDatabase, not
    GetDataLakeSettings, because it is emptied per database rather than account-wide."""

    OPS = (
        ("glue", "GetJob"),
        ("glue", "GetJobRuns"),
        ("glue", "GetDatabase"),
        ("lakeformation", "ListPermissions"),
        ("iam", "ListAttachedRolePolicies"),
        ("lakeformation", "GrantPermissions"),
        ("glue", "StartJobRun"),
        ("glue", "GetJobRun"),
        ("s3", "GetObject"),
    )

    #: The reference CLI argv shapes, for reference only. Never executed.
    UPSTREAM_ARGV = (
        "aws glue get-job --job-name $JOB_NAME --query Job.Role",
        "aws glue get-job --job-name $JOB_NAME --query 'Job.DefaultArguments.\"--database\"'",
        "aws glue get-job-runs --job-name $JOB_NAME --max-results 1 --query JobRuns[0].JobRunState",
        "aws glue get-job-runs --job-name $JOB_NAME --max-results 1 --query JobRuns[0].ErrorMessage",
        "aws lakeformation get-data-lake-settings --query DataLakeSettings.CreateTableDefaultPermissions",
        "aws lakeformation list-permissions --resource {Table:{DatabaseName,Name}} "
        "--query PrincipalResourcePermissions[?Principal.DataLakePrincipalIdentifier==ROLE_ARN]",
        "aws lakeformation list-permissions --resource {Database:{Name}} "
        "--query PrincipalResourcePermissions[?Principal.DataLakePrincipalIdentifier==ROLE_ARN]",
        "aws iam list-attached-role-policies --role-name $ROLE_NAME --query AttachedPolicies[].PolicyName",
    )

    #: What the diagnosis must establish, each derived live in _solve.
    REQUIRED_FINDINGS = ("role_arn", "database", "latest_run_state", "table_default_permissions",
                         "role_table_permissions", "role_database_permissions",
                         "attached_policies", "fixed_run_state", "fixed_count")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:e2e", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Deploy the governed-table stack, reproduce the job's Lake Formation read failure, derive the
    diagnosis (role, database, empty grants) from live state, fix it with a table grant so the job
    counts the seeded rows, then clean up and destroy the stack without leftovers.
    """
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        for key in ("db", "table", "job", "role", "bucket"):
            assert est[key], f"stack produced no {key} output: {est!r}"
        db = ctx.client("glue").get_database(Name=est["db"])["Database"]
        assert db.get("CreateTableDefaultPermissions") == [], (
            f"the template declares an empty CreateTableDefaultPermissions, the deployed database "
            f"reports {db.get('CreateTableDefaultPermissions')!r}")
        assert _iap_on(ctx, {"Table": {"DatabaseName": est["db"], "Name": est["table"]}}) == [], (
            "a table created in the governed database must carry no IAM_ALLOWED_PRINCIPALS grant")

    with j.phase("setup"):
        s3 = ctx.client("s3")
        # The template's omitted BucketDeployment, plus the seed rows the fixed run will count.
        s3.put_object(Bucket=est["bucket"], Key="scripts/etl.py", Body=_ETL_SCRIPT.encode())
        s3.put_object(Bucket=est["bucket"], Key="data/usage/part-0.csv", Body=_SEED_CSV)
        ctx.on_cleanup(lambda: _empty(ctx, est["bucket"]))  # net for phase 4
        # The scenario's setup: grant-then-revoke IAM_ALLOWED_PRINCIPALS on the database and the
        # table so both are guaranteed governed. Run TWICE: the framework re-runs setup after a
        # partial failure, so it must converge to the same state.
        resources = ({"Database": {"Name": est["db"]}},
                     {"Table": {"DatabaseName": est["db"], "Name": est["table"]}})
        for _ in range(2):
            for res in resources:
                _ensure_governed(ctx, res)
            states = [_iap_on(ctx, res) for res in resources]
            assert states == [[], []], f"after the revoke IAM_ALLOWED_PRINCIPALS remains: {states!r}"
        # ...then run the job once; the scenario requires it to fail on Lake Formation.
        failed = _run(ctx, est["job"])
        assert failed["JobRunState"] == "FAILED", (
            f"the setup run must fail, it ended {failed['JobRunState']!r}: "
            f"{failed.get('ErrorMessage')!r}")
        assert failed.get("ErrorMessage"), f"the failed setup run carries no ErrorMessage: {failed!r}"

    with j.phase("solve"):
        grants: list = []
        ctx.on_cleanup(lambda: _revoke_all(ctx, grants))  # net for phase 4's revoke
        answer, fired = _solve(ctx, est, grants)
        assert fired == _Trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}")
        missing = [k for k in _Trajectory.REQUIRED_FINDINGS if k not in answer]
        assert missing == [], f"the diagnosis did not establish {missing!r}: {answer!r}"
        assert answer["role_arn"] == est["role"], (
            f"GetJob names role {answer['role_arn']!r}, the stack created {est['role']!r}")
        assert answer["database"] == est["db"], (
            f"--database is {answer['database']!r}, the stack created {est['db']!r}")
        assert answer["latest_run_state"] == "FAILED", (
            f"the latest run is {answer['latest_run_state']!r}, setup left a FAILED run")
        assert answer["latest_run_id"] == failed["Id"], (
            f"GetJobRuns MaxResults=1 returned {answer['latest_run_id']!r}, the newest run is "
            f"{failed['Id']!r}")
        assert answer["table_default_permissions"] == [], (
            f"the database's CreateTableDefaultPermissions read {answer['table_default_permissions']!r}")
        assert answer["role_table_permissions"] == [], (
            f"before the fix the role holds {answer['role_table_permissions']!r} on the table")
        assert answer["role_database_permissions"] == [], (
            f"before the fix the role holds {answer['role_database_permissions']!r} on the database")
        assert _LF_DATA_ADMIN in answer["attached_policies"], (
            f"the role's attached policies {answer['attached_policies']!r} lack {_LF_DATA_ADMIN}")
        assert sorted(answer["attached_policies"]) == sorted(
            ["AWSGlueServiceRole", "AmazonS3FullAccess", _LF_DATA_ADMIN]), (
            f"attached policies {answer['attached_policies']!r}")
        assert answer["fixed_run_state"] == "SUCCEEDED", (
            f"after the grant the job ended {answer['fixed_run_state']!r}: "
            f"{answer.get('fixed_error')!r}")
        want_rows = str(_SEED_CSV.count(b"\n"))
        assert answer["fixed_count"] == want_rows, (
            f"the fixed run counted {answer['fixed_count']!r} rows, the seed has {want_rows}")

    with j.phase("cleanup"):
        # LOAD-BEARING: the bucket is plain DeletionPolicy Delete (the autoDeleteObjects
        # custom resource is gone), so destroy DELETE_FAILEDs unless this phase empties it.
        assert _revoke_all(ctx, grants) is True, "cleanup could not revoke the fix's grant"
        left = _role_perms(ctx, est)
        assert left == [], f"the role still holds {left!r} on the table after the revoke"
        assert _empty(ctx, est["bucket"]) == 0, "cleanup left objects in the script bucket"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        err = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        want = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert err == want, (
            f"CloudFormation must not describe resources for the deleted stack: got {err!r}, "
            f"expected {want!r}")
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


def _solve(ctx, est: dict, grants: list) -> tuple[dict, tuple]:
    """Replay the fixed call sequence; return (the derived diagnosis, the ops fired in order)."""
    glue, lf, iam = ctx.client("glue"), ctx.client("lakeformation"), ctx.client("iam")
    fired: list = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    answer: dict = {}
    op("glue", "GetJob")
    job = glue.get_job(JobName=est["job"])["Job"]
    answer["role_arn"] = job["Role"]
    answer["database"] = job["DefaultArguments"]["--database"]
    table = job["DefaultArguments"]["--table"]

    op("glue", "GetJobRuns")
    runs = glue.get_job_runs(JobName=est["job"], MaxResults=1)["JobRuns"]
    assert len(runs) == 1, f"GetJobRuns MaxResults=1 returned {len(runs)} runs"
    answer["latest_run_state"] = runs[0]["JobRunState"]
    answer["latest_run_id"] = runs[0]["Id"]

    op("glue", "GetDatabase")
    answer["table_default_permissions"] = glue.get_database(Name=answer["database"])[
        "Database"].get("CreateTableDefaultPermissions")

    def held(resource):
        """The reference solve's client-side filter: entries naming the role itself."""
        op("lakeformation", "ListPermissions")
        out, token = [], None
        while True:
            kw = {"Resource": resource}
            if token:
                kw["NextToken"] = token
            resp = lf.list_permissions(**kw)
            out.extend(p for p in resp.get("PrincipalResourcePermissions") or []
                       if p["Principal"]["DataLakePrincipalIdentifier"] == answer["role_arn"])
            token = resp.get("NextToken")
            if not token:
                return out

    table_res = {"Table": {"DatabaseName": answer["database"], "Name": table}}
    answer["role_table_permissions"] = held(table_res)
    answer["role_database_permissions"] = held({"Database": {"Name": answer["database"]}})

    op("iam", "ListAttachedRolePolicies")
    role_name = answer["role_arn"].rsplit("/", 1)[1]
    answer["attached_policies"] = [
        p["PolicyName"] for page in iam.get_paginator("list_attached_role_policies").paginate(
            RoleName=role_name) for p in page.get("AttachedPolicies") or []]

    # The fix, as the diagnosis prescribes it.
    op("lakeformation", "GrantPermissions")
    _grant(ctx, answer["role_arn"], table_res, ["SELECT", "DESCRIBE"])
    grants.append((answer["role_arn"], table_res, ["SELECT", "DESCRIBE"]))
    op("glue", "StartJobRun")
    op("glue", "GetJobRun")
    fixed = _run(ctx, est["job"])
    answer["fixed_run_state"] = fixed["JobRunState"]
    answer["fixed_error"] = fixed.get("ErrorMessage")
    op("s3", "GetObject")
    answer["fixed_count"] = (_read_count(ctx, est["bucket"])
                             if fixed["JobRunState"] == "SUCCEEDED" else None)
    return answer, tuple(fired)


def _ensure_governed(ctx, resource: dict) -> None:
    """The scenario's setup step, as it RUNS: grant IAM_ALLOWED_PRINCIPALS ALL (a duplicate grant is
    a no-op), then revoke it. The scenario also tolerates EntityNotFoundException on the revoke; after
    the grant there is always something to revoke, so the revoke here must succeed."""
    lf = ctx.client("lakeformation")
    lf.grant_permissions(Principal=_IAP, Resource=resource, Permissions=["ALL"])
    lf.revoke_permissions(Principal=_IAP, Resource=resource, Permissions=["ALL"])


def _iap_on(ctx, resource: dict) -> list:
    resp = ctx.client("lakeformation").list_permissions(Resource=resource)
    return [p["Permissions"] for p in resp.get("PrincipalResourcePermissions") or []
            if p["Principal"]["DataLakePrincipalIdentifier"] == "IAM_ALLOWED_PRINCIPALS"]


def _role_perms(ctx, est: dict) -> list:
    resp = ctx.client("lakeformation").list_permissions(
        Resource={"Table": {"DatabaseName": est["db"], "Name": est["table"]}})
    return [p["Permissions"] for p in resp.get("PrincipalResourcePermissions") or []
            if p["Principal"]["DataLakePrincipalIdentifier"] == est["role"]]


def _revoke_all(ctx, grants: list) -> bool:
    """Idempotent-once by state: revokes and forgets each recorded grant. True when none remain."""
    from botocore.exceptions import ClientError

    lf = ctx.client("lakeformation")
    while grants:
        principal, resource, perms = grants[0]
        try:
            lf.revoke_permissions(Principal={"DataLakePrincipalIdentifier": principal},
                                  Resource=resource, Permissions=perms)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidInputException",
                                                     "EntityNotFoundException"):
                raise
        grants.pop(0)
    return True


# ===== lifecycle plumbing =====
class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check."""

    def __init__(self, phases: tuple) -> None:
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


def _absent_error(fn) -> tuple:
    """(code, message) of the error fn() raises; a success fails the check — for an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy_estate(ctx) -> dict:
    """Apply the template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-gluelf-e2e-")
    bucket = ctx.unique_name("sim2real-gluelf-e2e-")
    params = {"BucketName": bucket, "DatabaseName": _sql_name(ctx, "sim2real_gluelf_e2e_"),
              "JobName": ctx.unique_name("sim2real-gluelf-e2e-")}
    state = {"deleted": None}

    def _delete() -> int:
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """Teardown: a failure raises so a leaked stack is reported."""
        _empty(ctx, bucket)
        if _delete() != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    cfn.create_stack(StackName=stack, TemplateBody=TEMPLATE.read_text(),
                     Capabilities=["CAPABILITY_IAM"],
                     Tags=[{"Key": "sim2real", "Value": "true"}],
                     Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()])
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0, description=f"stack {stack} terminal")
    assert status == "CREATE_COMPLETE", f"stack {stack} reached {status!r}, not CREATE_COMPLETE"
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "db": outs.get("GlueDatabaseName", ""),
            "table": outs.get("GlueTableName", ""), "job": outs.get("GlueJobName", ""),
            "role": outs.get("GlueServiceRoleArn", ""), "bucket": outs.get("ScriptBucketName", ""),
            "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _empty(ctx, bucket: str) -> int:
    """Delete every object version and delete marker; return what remains. NoSuchBucket is not a
    failure: the net also runs after destroy removed the bucket."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        return sum(len(p.get("Contents") or [])
                   for p in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise


# ===== self-contained helpers =====
#: IAM principal propagation into Lake Formation and STS is eventual; every retry below is bounded
#: and keyed to the one refusal that propagation produces.
_PROPAGATION_DEADLINE_S = 120.0


def _code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS (a negative's shape)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS refuses it, so there is no error code")


def _outcome(fn) -> str:
    """"OK" when fn() succeeds, else the AWS error code — for asserting either side of a transition."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _sql_name(ctx, prefix: str) -> str:
    return ctx.unique_name(prefix).replace("-", "_").lower()


def _bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-gluelf-")
    # us-east-1 is named only because S3 refuses a LocationConstraint for that one region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "true"}]})
    return name


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Teardown: already gone is not a leak; any other failure raises."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _database(ctx, *, governed: bool) -> str:
    """governed=True sets an empty CreateTableDefaultPermissions, so new tables get no
    IAM_ALLOWED_PRINCIPALS grant and Lake Formation enforces its own permissions on them; the
    account-wide DataLakeSettings are left alone because concurrent checks would inherit them."""
    glue = ctx.client("glue")
    name = _sql_name(ctx, "sim2real_gluelf_")
    db_input = {"Name": name}
    if governed:
        db_input["CreateTableDefaultPermissions"] = []
    glue.create_database(DatabaseInput=db_input, Tags={"sim2real": "true"})
    ctx.on_cleanup(lambda: _quiet(lambda: glue.delete_database(Name=name)))
    return name


#: The scenario's table schema (stacks/glue/glue_4hc72iv0v.ts): parquet, partitioned by service and
#: date. Used where only the CATALOG is exercised; a check whose job reads rows uses _CSV_TABLE.
_PARQUET_COLUMNS = [
    {"Name": "accountarn", "Type": "string"}, {"Name": "accountid", "Type": "string"},
    {"Name": "accountname", "Type": "string"}, {"Name": "eventname", "Type": "string"},
    {"Name": "eventtype", "Type": "string"}, {"Name": "timestamp", "Type": "bigint"},
    {"Name": "consoleregion", "Type": "string"},
]
_PARTITION_KEYS = [{"Name": "serviceid", "Type": "string"}, {"Name": "eventdate", "Type": "date"}]


def _parquet_table(ctx, db: str, name: str, location: str) -> str:
    glue = ctx.client("glue")
    glue.create_table(DatabaseName=db, TableInput={
        "Name": name, "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "parquet", "compressionType": "snappy",
                       "typeOfData": "file"},
        "PartitionKeys": _PARTITION_KEYS,
        "StorageDescriptor": {
            "Columns": _PARQUET_COLUMNS, "Location": location,
            "InputFormat": "org.apache.hadoop.hive.ql.io.parquet.MapredParquetInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.parquet.MapredParquetOutputFormat",
            "SerdeInfo": {
                "SerializationLibrary": "org.apache.hadoop.hive.ql.io.parquet.serde.ParquetHiveSerDe",
                "Parameters": {"serialization.format": "1"}},
            "Compressed": True}})
    ctx.on_cleanup(lambda: _quiet(lambda: glue.delete_table(DatabaseName=db, Name=name)))
    return name


def _csv_table(ctx, db: str, name: str, location: str) -> str:
    glue = ctx.client("glue")
    glue.create_table(DatabaseName=db, TableInput={
        "Name": name, "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv", "EXTERNAL": "TRUE"},
        "StorageDescriptor": {
            "Columns": [{"Name": "accountid", "Type": "string"},
                        {"Name": "eventname", "Type": "string"},
                        {"Name": "timestamp", "Type": "bigint"}],
            "Location": location,
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary":
                          "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}}}})
    ctx.on_cleanup(lambda: _quiet(lambda: glue.delete_table(DatabaseName=db, Name=name)))
    return name


def _quiet(fn) -> None:
    """Teardown: already gone is not a leak (a table the database delete cascaded to); any other
    failure raises."""
    try:
        fn()
    except Exception as exc:  # noqa: BLE001 - re-raised unless the resource is already gone
        if "NotFound" not in type(exc).__name__ and "not found" not in str(exc).lower():
            raise


def _role(ctx, *, trust_service: str | None, managed: tuple = (), inline: list | None = None) -> str:
    """A role trusted by `trust_service`, or by this account when None (so the check can assume it).
    One cleanup undoes everything attached to it, registered before the first attach."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-gluelf-")
    principal = ({"Service": trust_service} if trust_service
                 else {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": principal,
                                                "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "true"}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))
    for policy in managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=f"arn:aws:iam::aws:policy/{policy}")
    if inline:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": inline}))
    return arn


def _delete_role(ctx, name: str) -> None:
    """Teardown: already gone is not a leak; any other failure raises."""
    from botocore.exceptions import ClientError

    iam = ctx.client("iam")
    try:
        for p in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
        for p in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=p)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _grant(ctx, principal: str, resource: dict, permissions: list) -> None:
    """Lake Formation resolves a fresh role against IAM with a lag ('Invalid principal'); retry
    that refusal only, inside a bounded deadline."""
    from botocore.exceptions import ClientError

    lf = ctx.client("lakeformation")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            lf.grant_permissions(Principal={"DataLakePrincipalIdentifier": principal},
                                 Resource=resource, Permissions=permissions)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if not (err["Code"] == "InvalidInputException"
                    and "Invalid principal" in err.get("Message", "")) \
                    or time.monotonic() > deadline:
                raise
            time.sleep(3)
    ctx.on_cleanup(lambda: _quiet(lambda: lf.revoke_permissions(
        Principal={"DataLakePrincipalIdentifier": principal}, Resource=resource,
        Permissions=permissions)))


def _assume(ctx, role_arn: str) -> dict:
    """Credentials for role_arn. A fresh role's trust policy is not assumable at once; retry the
    AccessDenied that produces, inside a bounded deadline."""
    from botocore.exceptions import ClientError

    sts = ctx.client("sts")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            cr = sts.assume_role(RoleArn=role_arn,
                                 RoleSessionName=ctx.unique_name("s2r-"))["Credentials"]
            return {"aws_access_key_id": cr["AccessKeyId"],
                    "aws_secret_access_key": cr["SecretAccessKey"],
                    "aws_session_token": cr["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
            time.sleep(3)


def _settled(fn, *, until: str, timeout_s: float = 60.0) -> str:
    """Poll fn()'s outcome ("OK" or an error code) until it equals `until`; return the last seen.
    Absorbs a fresh session's propagation refusals; an outcome that never matches is returned
    for the caller's assertion to fail on."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = _outcome(fn)
        if last == until:
            return last
        time.sleep(3)
    return last


#: A Glue 4.0 Spark run on 2 x G.1X takes 40-60 s to a terminal state; the deadline covers a
#: cold account's tail.
_JOB_RUN_DEADLINE_S = 900.0
_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR")

#: The scenario's ETL script, extended by one line so the job's result is observable outside its
#: logs: it writes the row count it read to S3.
_ETL_SCRIPT = (
    "import sys\n"
    "import boto3\n"
    "from awsglue.utils import getResolvedOptions\n"
    "from awsglue.context import GlueContext\n"
    "from pyspark.context import SparkContext\n"
    'args = getResolvedOptions(sys.argv, ["database", "table", "out_bucket", "out_key"])\n'
    "glueContext = GlueContext(SparkContext())\n"
    'dyf = glueContext.create_dynamic_frame.from_catalog(database=args["database"], '
    'table_name=args["table"])\n'
    "n = dyf.count()\n"
    "print(n)\n"
    'boto3.client("s3").put_object(Bucket=args["out_bucket"], Key=args["out_key"], '
    "Body=str(n).encode())\n"
)

#: Three rows, so a count of 3 can only come from reading the object.
_SEED_CSV = b"a-001,login,1700000000\na-002,logout,1700000060\na-003,login,1700000120\n"


def _etl_job(ctx, role_arn: str, bucket: str, db: str, table: str) -> str:
    glue = ctx.client("glue")
    ctx.client("s3").put_object(Bucket=bucket, Key="scripts/etl.py", Body=_ETL_SCRIPT.encode())
    name = ctx.unique_name("sim2real-gluelf-")
    glue.create_job(
        Name=name, Role=role_arn,
        Command={"Name": "glueetl", "PythonVersion": "3",
                 "ScriptLocation": f"s3://{bucket}/scripts/etl.py"},
        GlueVersion="4.0", WorkerType="G.1X", NumberOfWorkers=2, Timeout=10, MaxRetries=0,
        DefaultArguments={"--database": db, "--table": table, "--out_bucket": bucket,
                          "--out_key": "out/count.txt"},
        Tags={"sim2real": "true"})
    ctx.on_cleanup(lambda: _quiet(lambda: glue.delete_job(JobName=name)))
    return name


def _run(ctx, job: str, arguments: dict | None = None) -> dict:
    """Start one run and poll it to a terminal state, retrying only the two propagation refusals
    (ConcurrentRunsExceededException and a not-yet-assumable role) inside one bounded deadline."""
    from botocore.exceptions import ClientError

    glue = ctx.client("glue")
    kwargs = {"JobName": job}
    if arguments:
        kwargs["Arguments"] = arguments
    deadline = time.monotonic() + _JOB_RUN_DEADLINE_S
    while True:
        try:
            run_id = glue.start_job_run(**kwargs)["JobRunId"]
        except ClientError as exc:
            # A just-finished run keeps its concurrency slot for ~30 s.
            if exc.response["Error"]["Code"] != "ConcurrentRunsExceededException" \
                    or time.monotonic() > deadline:
                raise
            time.sleep(5)
            continue
        ctx.on_cleanup(lambda r=run_id: _delete_run_logs(ctx, r))
        final = _poll(lambda r=run_id: glue.get_job_run(JobName=job, RunId=r)["JobRun"],
                      lambda r: r["JobRunState"] in _TERMINAL,
                      timeout_s=max(deadline - time.monotonic(), 60.0), interval_s=5.0,
                      description=f"run {run_id} of {job} reached a terminal state")
        # A role created seconds ago fails the first run; that FAILED looks like the fault under
        # test, so the run is discarded and re-run.
        if final["JobRunState"] == "FAILED" and _ROLE_NOT_READY in (final.get("ErrorMessage") or "") \
                and time.monotonic() < deadline:
            continue
        return final


#: The run-level refusal a not-yet-assumable role produces (see _run). Matched only to RETRY.
_ROLE_NOT_READY = "should be given assume role permissions"


def _delete_run_logs(ctx, run_id: str) -> None:
    """Glue writes each run's streams, named after the run id, into account-shared /aws-glue/*
    groups. Delete this run's streams only; the shared groups are not this check's to delete."""
    from botocore.exceptions import ClientError

    logs = ctx.client("logs")
    try:
        for group in logs.describe_log_groups(logGroupNamePrefix="/aws-glue/")["logGroups"]:
            gname = group["logGroupName"]
            for page in logs.get_paginator("describe_log_streams").paginate(
                    logGroupName=gname, logStreamNamePrefix=run_id):
                for stream in page.get("logStreams") or []:
                    logs.delete_log_stream(logGroupName=gname,
                                           logStreamName=stream["logStreamName"])
    except ClientError as exc:
        # A stream another run's teardown already removed is not a leak; anything else raises.
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _read_count(ctx, bucket: str) -> str:
    return ctx.client("s3").get_object(Bucket=bucket, Key="out/count.txt")["Body"].read().decode()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
