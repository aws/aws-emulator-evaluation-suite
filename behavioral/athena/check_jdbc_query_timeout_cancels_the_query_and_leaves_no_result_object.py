"""jdbc-query-timeout-cancels-the-query-and-leaves-no-result-object."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path

from behavioral_harness import tags

CHECK = "jdbc-query-timeout-cancels-the-query-and-leaves-no-result-object"
GROUP = "state-machine"
SERVICES = ["athena"]

#: Pinned Athena JDBC 3.x uber jar (https://docs.aws.amazon.com/athena/latest/ug/jdbc-v3-driver.html).
#: The uber jar bundles the streaming client that speaks the port-444 streaming service.
_JDBC_VERSION = "3.8.1"
_JDBC_JAR_URL = (
    "https://downloads.athena.us-east-1.amazonaws.com/drivers/JDBC/3.8.1/"
    "athena-jdbc-3.8.1-with-dependencies.jar"
)
_JAR_NAME = "athena-jdbc-3.8.1-with-dependencies.jar"
#: `com.amazon.athena.jdbc.AthenaDriver` per the "Driver class" section of
#: https://docs.aws.amazon.com/athena/latest/ug/jdbc-v3-driver-getting-started.html.
_DRIVER_CLASS_ENTRY = "com/amazon/athena/jdbc/AthenaDriver.class"
#: A JDK (not a JRE) because the probe is compiled in-container. The JDBC 3.x driver needs Java 8+
#: (https://docs.aws.amazon.com/athena/latest/ug/jdbc-v3-driver.html, System Requirements).
_JDK_IMAGE = "public.ecr.aws/amazoncorretto/amazoncorretto:21"
#: Emitted by the Java probe so the check can find its one JSON line among SLF4J/driver noise.
_SENTINEL = "__SIM2REAL_JSON__"

#: javac + JVM start + one Athena query in the pre-seeded JDK image.
_JAVA_TIMEOUT_S = 600.0
#: Where the pinned driver jar (~25 MB) is pre-seeded, a prerequisite like the image.
_JAR_PATH = Path.home() / ".cache" / "sim2real" / _JAR_NAME


def _empty_and_delete_bucket(s3, bucket):
    """Delete EVERY object, then the bucket. Athena writes `<qid>.csv`, `<qid>.csv.metadata` and
    `<qid>.txt` into the output location, so DeleteBucket alone would fail."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        objs = page.get("Contents", [])
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in objs]})
    s3.delete_bucket(Bucket=bucket)


def _make_bucket(ctx, prefix):
    s3 = ctx.client("s3")
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    if ctx.region and ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket,
        Tagging={
            "TagSet": [
                {"Key": "sim2real", "Value": CHECK[:250]},
                {"Key": "sim2real:managed", "Value": "true"},
            ]
        },
    )
    return bucket


def _output_location(ctx):
    return f"s3://{_make_bucket(ctx, 'sim2real-behav-athena-results-')}/results/"


def _start_query(athena, out, query_string, workgroup=None, database=None, **extra):
    kwargs = {"QueryString": query_string, "ResultConfiguration": {"OutputLocation": out}}
    if workgroup:
        kwargs["WorkGroup"] = workgroup
    if database:
        kwargs["QueryExecutionContext"] = {"Database": database}
    kwargs.update(extra)
    return athena.start_query_execution(**kwargs)["QueryExecutionId"]


def _wait_terminal(athena, qid, timeout_s=300.0, interval_s=2.0):
    """Poll GetQueryExecution to a REQUIRED terminal state with a bounded deadline.

    300s because a query over an external table also pays Glue resolution, planning and S3 listing.
    """
    terminal = ("SUCCEEDED", "FAILED", "CANCELLED")
    deadline = time.monotonic() + timeout_s
    state = None
    while time.monotonic() < deadline:
        state = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]["State"]
        if state in terminal:
            return state
        time.sleep(interval_s)
    raise AssertionError(
        f"query {qid} did not reach a terminal state within {timeout_s}s (last={state})"
    )


def _run_sql(athena, out, sql, database=None, workgroup=None, **extra):
    """Run a statement to SUCCEEDED or raise, naming the engine's own reason."""
    qid = _start_query(athena, out, sql, database=database, workgroup=workgroup, **extra)
    state = _wait_terminal(athena, qid)
    if state != "SUCCEEDED":
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        raise AssertionError(
            f"statement reached {state}, expected SUCCEEDED: {sql[:200]!r} -- "
            f"{status.get('StateChangeReason')}"
        )
    return qid


def _dml_name(database, table):
    """Fully-qualified table name for a DML (SELECT/EXECUTE) statement.

    Athena parses DML with the Trino parser, which quotes identifiers with double quotes; a
    backtick in a SELECT is refused with InvalidRequestException.
    """
    return f'"{database}"."{table}"'


def _api_data_rows(athena, qid):
    """Every GetQueryResults data row for *qid* as a list of lists of str-or-None, header dropped.

    NULL and the empty string are DIFFERENT on this wire: a NULL Datum carries NO `VarCharValue`
    key at all, an empty string carries `VarCharValue: ""`. Pages are concatenated.
    """
    rows = []
    token = None
    while True:
        kwargs = {"QueryExecutionId": qid, "MaxResults": 1000}
        if token:
            kwargs["NextToken"] = token
        page = athena.get_query_results(**kwargs)
        rows.extend(
            [d.get("VarCharValue") for d in r["Data"]] for r in page["ResultSet"]["Rows"]
        )
        token = page.get("NextToken")
        if not token:
            break
    # Row 0 of page 1 of a SELECT repeats the column labels.
    return rows[1:]


def _require_jdbc_prerequisites():
    """Fail as ``tool_missing`` when the driver jar or the JDK image is not pre-seeded.

    The jar is verified structurally (size, zip, driver class entry): AWS publishes no checksum.
    """
    from fidelity_tests_runner import RequiredToolMissing

    missing = []
    jar = f"Athena JDBC {_JDBC_VERSION} uber jar at {_JAR_PATH} (pre-seed it from {_JDBC_JAR_URL})"
    if not _JAR_PATH.is_file():
        missing.append(jar)
    elif _JAR_PATH.stat().st_size <= 20_000_000 or not zipfile.is_zipfile(_JAR_PATH):
        missing.append(f"{jar}: the file there is not the >20 MB uber jar")
    else:
        with zipfile.ZipFile(_JAR_PATH) as zf:
            if _DRIVER_CLASS_ENTRY not in set(zf.namelist()):
                missing.append(f"{jar}: the file there has no {_DRIVER_CLASS_ENTRY}")
    seeded = subprocess.run(
        ["docker", "image", "inspect", _JDK_IMAGE],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if seeded.returncode != 0:
        missing.append(f"docker image {_JDK_IMAGE} (pre-seed it on the runner)")
    if missing:
        raise RequiredToolMissing(missing)


def _jar_path():
    """The pinned driver jar, checked by ``_require_jdbc_prerequisites``."""
    return _JAR_PATH


def _jdbc_workspace(ctx):
    """A private temp dir holding the driver jar, the credential env-file and the Java probe.

    Mode 0700 and removed at teardown, because it holds session credentials.
    """
    ws = Path(tempfile.mkdtemp(prefix="sim2real-athena-jdbc-"))
    ws.chmod(0o700)
    ctx.on_cleanup(lambda: shutil.rmtree(ws, ignore_errors=True))
    shutil.copy2(_jar_path(), ws / _JAR_NAME)
    env = ctx.subprocess_env()
    lines = [
        f"{k}={env[k]}"
        for k in (
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "AWS_REGION",
            "AWS_DEFAULT_REGION",
            "AWS_ENDPOINT_URL",
        )
        if env.get(k)
    ]
    assert lines, (
        "ctx.subprocess_env() carried no AWS_* variables, so the container would sign with no "
        "identity at all; the JDBC driver's DefaultChain has nothing else to read in a container"
    )
    env_file = ws / "aws.env"
    env_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    env_file.chmod(0o600)
    return ws


def _driver_properties(ctx, out, database=None, extra=None):
    """The JDBC 3.x connection properties for this target.

    Property names match the driver's getPropertyInfo list, which spells `WorkGroup` with a capital
    G; an unrecognised property is silently ignored. Endpoints follow ctx.subprocess_env().
    """
    props = {
        "Region": ctx.region,
        "OutputLocation": out,
        "Catalog": "AwsDataCatalog",
        "CredentialsProvider": "DefaultChain",
    }
    if database:
        props["Database"] = database
    # The driver's SDK reads Athena's and S3's endpoint from the environment it is given; its
    # streaming client takes none, so it gets the Athena host on port 444, resolved by ctx.
    props["AthenaStreamingEndpoint"] = ctx.service_url(
        f"https://athena.{ctx.region}.amazonaws.com:444")
    props.update(extra or {})
    for key, value in props.items():
        assert "\\" not in value and "\n" not in value, (
            f"driver property {key}={value!r} would be mangled by java.util.Properties escaping; "
            f"no value this check builds may contain a backslash or a newline"
        )
    return props


def _run_java(ctx, ws, cls, source, args=(), *, props=None, sql=None, timeout_s=_JAVA_TIMEOUT_S):
    """Compile and run a one-class JDBC probe in a pinned JDK container; return its JSON line.

    The SQL goes through a file rather than argv so no shell or Java quoting can alter it.
    """
    (ws / f"{cls}.java").write_text(source, encoding="utf-8")
    if props is not None:
        (ws / "probe.properties").write_text(
            "".join(f"{k}={v}\n" for k, v in props.items()), encoding="utf-8"
        )
    if sql is not None:
        (ws / "probe.sql").write_text(sql, encoding="utf-8")
    for a in args:
        assert "'" not in str(a), (
            f"probe argument {a!r} contains a single quote, which would break the container's "
            f"shell quoting; every argument this check passes is a number or a generated identifier"
        )
    quoted = " ".join(f"'{a}'" for a in args)
    cmd = [
        "docker",
        "run",
        "--rm",
        "--pull",
        "never",
        "--network",
        "host",
        "--env-file",
        str(ws / "aws.env"),
        "-v",
        f"{ws}:/w",
        "-w",
        "/w",
        _JDK_IMAGE,
        "sh",
        "-c",
        f"javac -cp /w/{_JAR_NAME} {cls}.java && java -cp /w/{_JAR_NAME}:/w {cls} {quoted}",
    ]
    # --pull never: the JDK image is a pre-seeded prerequisite checked by _require_jdbc_prerequisites.
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, check=False)
    lines = [ln for ln in proc.stdout.splitlines() if ln.startswith(_SENTINEL)]
    assert len(lines) == 1, (
        f"the JDBC probe must print exactly one {_SENTINEL} line; got {len(lines)} "
        f"(rc={proc.returncode}) stderr_tail={proc.stderr[-400:]!r} "
        f"stdout_tail={proc.stdout[-200:]!r}"
    )
    return json.loads(lines[0][len(_SENTINEL) :])

#: One JDBC probe: connect, run /w/probe.sql, and print one
#: JSON line describing the ResultSetMetaData and every cell (value, wasNull, runtime class). argv
#: is (fetchSize, queryTimeoutSeconds); 0 means "leave the JDBC default alone".
_PROBE_JAVA = r"""
import java.io.FileReader;
import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Properties;

public class Probe {

    static String esc(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') {
                b.append('\\').append(c);
            } else if (c == '\n') {
                b.append("\\n");
            } else if (c == '\r') {
                b.append("\\r");
            } else if (c == '\t') {
                b.append("\\t");
            } else if (c < 0x20) {
                b.append(String.format("\\u%04x", (int) c));
            } else {
                b.append(c);
            }
        }
        return b.append('"').toString();
    }

    /* The doc says to unwrap Statement/PreparedStatement/ResultSet instances to
       com.amazon.athena.jdbc.AthenaResultSet ("Query ID retrieval",
       jdbc-v3-driver-getting-started.html), but that interface does not exist on the pinned 3.8.1
       jar's AthenaStatement (javap on the driver: AthenaStatement extends AthenaStatementBase,
       which implements AthenaQueryExecution -- NOT AthenaResultSet -- and AthenaResultSet
       separately implements the same AthenaQueryExecution interface). Unwrapping a Statement to
       AthenaResultSet therefore always throws ClassCastException-under-unwrap; the common
       interface both classes actually implement is AthenaQueryExecution, so that is what this
       probe unwraps to. Measured against the real driver jar, not the doc's example.
       A failure is REPORTED, never swallowed: it lands in queryExecutionIdError and the python
       side asserts on it, so the check fails loudly and names the cause. */
    static String qidError = null;

    /* How many rows the cursor had already handed over when an exception hit. It is a FIELD and not
       a local so the error branch can report it: "the driver delivered N rows and then failed" is
       the silent-truncation shape a refusal check has to be able to distinguish from "the driver
       delivered nothing". */
    static int rowsRead = 0;

    static String qid(Object o) {
        if (o == null) {
            return null;
        }
        try {
            com.amazon.athena.jdbc.AthenaQueryExecution a =
                ((java.sql.Wrapper) o).unwrap(com.amazon.athena.jdbc.AthenaQueryExecution.class);
            return a.getQueryExecutionId();
        } catch (Throwable t) {
            qidError = o.getClass().getName() + " -> " + t.getClass().getName() + ": "
                + t.getMessage();
            return null;
        }
    }

    public static void main(String[] argv) {
        String json;
        try {
            json = probe(argv);
        } catch (Throwable t) {
            json = "{\"ok\":false,\"harnessError\":"
                + esc(t.getClass().getName() + ": " + t.getMessage()) + "}";
        }
        System.out.println("__SIM2REAL_JSON__" + json);
        System.out.flush();
    }

    static String probe(String[] argv) throws Exception {
        int fetchSize = argv.length > 0 ? Integer.parseInt(argv[0]) : 0;
        int queryTimeout = argv.length > 1 ? Integer.parseInt(argv[1]) : 0;
        Properties p = new Properties();
        try (Reader r = new FileReader("/w/probe.properties")) {
            p.load(r);
        }
        String sql = new String(Files.readAllBytes(Paths.get("/w/probe.sql")), "UTF-8").trim();
        StringBuilder b = new StringBuilder();
        Connection c = null;
        Statement st = null;
        ResultSet rs = null;
        try {
            java.sql.Driver drv = new com.amazon.athena.jdbc.AthenaDriver();
            c = drv.connect("jdbc:athena://", p);
            st = c.createStatement();
            if (fetchSize > 0) {
                st.setFetchSize(fetchSize);
            }
            if (queryTimeout > 0) {
                st.setQueryTimeout(queryTimeout);
            }
            long t0 = System.nanoTime();
            rs = st.executeQuery(sql);
            ResultSetMetaData md = rs.getMetaData();
            int n = md.getColumnCount();
            b.append("{\"ok\":true,\"columns\":[");
            for (int i = 1; i <= n; i++) {
                if (i > 1) {
                    b.append(',');
                }
                b.append("{\"label\":").append(esc(md.getColumnLabel(i)))
                    .append(",\"type\":").append(md.getColumnType(i))
                    .append(",\"typeName\":").append(esc(md.getColumnTypeName(i)))
                    .append(",\"className\":").append(esc(md.getColumnClassName(i)))
                    .append(",\"precision\":").append(md.getPrecision(i))
                    .append(",\"scale\":").append(md.getScale(i))
                    .append(",\"nullable\":").append(md.isNullable(i))
                    .append('}');
            }
            b.append("],\"rows\":[");
            while (rs.next()) {
                if (rowsRead > 0) {
                    b.append(',');
                }
                b.append('[');
                for (int i = 1; i <= n; i++) {
                    if (i > 1) {
                        b.append(',');
                    }
                    String v = rs.getString(i);
                    boolean wasNull = rs.wasNull();
                    Object o = rs.getObject(i);
                    b.append("{\"s\":").append(esc(v))
                        .append(",\"null\":").append(wasNull)
                        .append(",\"cls\":").append(esc(o == null ? null : o.getClass().getName()))
                        .append('}');
                }
                b.append(']');
                rowsRead++;
            }
            b.append("],\"rowCount\":").append(rowsRead);
            b.append(",\"elapsedMillis\":").append((System.nanoTime() - t0) / 1000000L);
            b.append(",\"queryExecutionId\":").append(esc(qid(rs)));
            b.append(",\"queryExecutionIdError\":").append(esc(qidError)).append('}');
        } catch (SQLException e) {
            String fromStatement = qid(st);
            b.setLength(0);
            b.append("{\"ok\":false,\"errorClass\":").append(esc(e.getClass().getName()))
                .append(",\"sqlState\":").append(esc(e.getSQLState()))
                .append(",\"errorCode\":").append(e.getErrorCode())
                .append(",\"message\":").append(esc(e.getMessage()))
                .append(",\"causeChain\":").append(esc(chain(e)))
                .append(",\"rowsBeforeError\":").append(rowsRead)
                .append(",\"queryExecutionId\":").append(esc(fromStatement))
                .append(",\"queryExecutionIdError\":").append(esc(qidError)).append('}');
        } finally {
            close(rs);
            close(st);
            close(c);
        }
        return b.toString();
    }

    static String chain(Throwable t) {
        StringBuilder b = new StringBuilder();
        for (Throwable x = t; x != null && b.length() < 4000; x = x.getCause()) {
            if (b.length() > 0) {
                b.append(" | ");
            }
            b.append(x.getClass().getName()).append(": ").append(x.getMessage());
        }
        return b.toString();
    }

    /* Close failures are appended to qidError rather than dropped, so a driver that cannot close
       a handle is still visible in the check's failure text. */
    static void close(AutoCloseable x) {
        if (x == null) {
            return;
        }
        try {
            x.close();
        } catch (Exception e) {
            qidError = (qidError == null ? "" : qidError + " | ") + "close("
                + x.getClass().getName() + "): " + e.getClass().getName();
        }
    }
}
"""


def _jdbc_rows(payload):
    """The probe's rows as lists of str-or-None, so they compare directly with _api_data_rows."""
    return [[None if cell["null"] else cell["s"] for cell in row] for row in payload["rows"]]


def _workgroup(ctx, athena, out, configuration=None):
    """A dedicated workgroup, so ListQueryExecutions returns only THIS check's executions.

    RecursiveDeleteOption=True on teardown: a workgroup that has run a query needs it to delete.
    """
    name = ctx.unique_name("sim2real-athena-jdbc-wg-")
    config = {"ResultConfiguration": {"OutputLocation": out}}
    config.update(configuration or {})
    ctx.on_cleanup(
        lambda: athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)
    )
    athena.create_work_group(
        Name=name,
        Configuration=config,
        Tags=[
            {"Key": "sim2real", "Value": CHECK[:250]},
            {"Key": "sim2real:managed", "Value": "true"},
        ],
    )
    return name


def _execution_for_marker(athena, workgroup, marker, *, timeout_s=120.0, interval_s=3.0):
    """The one QueryExecution in *workgroup* whose QueryString carries *marker*.

    Correlates a JDBC-submitted query without trusting the driver's id. ListQueryExecutions is
    eventually consistent right after submission, so the lookup is a bounded retry.
    """
    deadline = time.monotonic() + timeout_s
    seen = 0
    while time.monotonic() < deadline:
        ids = athena.list_query_executions(WorkGroup=workgroup).get("QueryExecutionIds", [])
        seen = len(ids)
        if ids:
            details = athena.batch_get_query_execution(QueryExecutionIds=ids)["QueryExecutions"]
            hits = [d for d in details if marker in d.get("Query", "")]
            if len(hits) == 1:
                return hits[0]
            assert len(hits) < 2, (
                f"marker {marker!r} must identify exactly one execution in workgroup "
                f"{workgroup}; it matched {len(hits)}"
            )
        time.sleep(interval_s)
    raise AssertionError(
        f"no QueryExecution in workgroup {workgroup} carried the marker {marker!r} within "
        f"{timeout_s}s ({seen} executions listed) -- the JDBC submission never reached Athena"
    )


#: Long enough that Athena cannot finish it in _QUERY_TIMEOUT_S. One SEQUENCE call is capped at
#: 50000 entries, so a CROSS JOIN of two in-bound SEQUENCE calls multiplies past the cap.
_LONG_AGGREGATION = (
    "count(*) FROM UNNEST(SEQUENCE(1, 49999)) AS a(x) CROSS JOIN UNNEST(SEQUENCE(1, 49999)) AS b(y)"
)
#: The JDBC query timeout, in seconds, that the driver must honour by cancelling.
_QUERY_TIMEOUT_S = 5
#: Bounded wait for the CANCEL to become visible on the API side. The driver's cancel is a
#: StopQueryExecution, which is asynchronous: the state moves to CANCELLED shortly after.
_CANCEL_VISIBLE_TIMEOUT_S = 120.0
#: Bounded wait for the positive control's result object to become listable; the measured latency
#: scales the absence window.
_RESULT_OBJECT_TIMEOUT_S = 120.0
#: The absence hold is min(max(3 x measured latency, 30), 90) seconds.
_ABSENCE_HOLD_CAP = 90.0
_ABSENCE_HOLD_FLOOR = 30.0


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:native", "plane:data")
def run(ctx) -> None:
    """`Statement.setQueryTimeout` makes the JDBC driver cancel a long-running query: the driver
    raises SQLTimeoutException with no rows, the execution is CANCELLED, and no result object lands.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/jdbc-v3-driver.html
    """
    from fidelity_tests_runner import require_tools

    require_tools("docker")
    _require_jdbc_prerequisites()

    athena = ctx.client("athena")
    s3 = ctx.client("s3")
    results_bucket = _make_bucket(ctx, "sim2real-behav-athena-results-")
    prefix = "results/"
    out = f"s3://{results_bucket}/{prefix}"
    workgroup = _workgroup(ctx, athena, out)

    ws = _jdbc_workspace(ctx)
    sql_of = lambda marker: f"SELECT {_LONG_AGGREGATION} /* {marker} */"  # noqa: E731

    # ---- calibration over the API: the statement really runs longer than the timeout --------
    # It also measures how long a SUCCEEDED query takes to make its result object listable.
    control_marker = ctx.unique_name("ctl")
    started = time.monotonic()
    control_qid = _start_query(athena, out, sql_of(control_marker), workgroup=workgroup)
    ctx.on_cleanup(lambda: athena.stop_query_execution(QueryExecutionId=control_qid))
    control_state = _wait_terminal(athena, control_qid)
    control_elapsed = time.monotonic() - started
    control_reason = athena.get_query_execution(QueryExecutionId=control_qid)["QueryExecution"][
        "Status"
    ].get("StateChangeReason")
    assert control_state == "SUCCEEDED", (
        f"calibration: the statement with no timeout at all must SUCCEED, so the cancellation "
        f"below is attributable to the timeout and not to a broken statement; it reached "
        f"{control_state} ({control_reason!r})"
    )
    assert control_elapsed > _QUERY_TIMEOUT_S, (
        f"the statement must take longer than the {_QUERY_TIMEOUT_S}s JDBC query timeout, or the "
        f"timeout can never fire and this check asserts nothing; it finished in "
        f"{control_elapsed:.1f}s -- raise the SEQUENCE bound in _LONG_AGGREGATION"
    )
    control_rows = _api_data_rows(athena, control_qid)
    assert control_rows and control_rows[0][0].isdigit(), (
        f"calibration: the aggregation must return a count; got {control_rows}"
    )
    object_latency = _result_object_latency_s(s3, results_bucket, prefix, control_qid)

    # ---- positive control over JDBC with the default query timeout (0 = run until complete) ---
    positive_marker = ctx.unique_name("pos")
    positive = _run_java(
        ctx,
        ws,
        "Probe",
        _PROBE_JAVA,
        args=(0, 0),
        props=_driver_properties(ctx, out, extra={"WorkGroup": workgroup}),
        sql=sql_of(positive_marker),
    )
    assert positive.get("ok") is True, (
        f"positive control: the identical statement over JDBC with NO query timeout must return a "
        f"result set; the driver reported {str(positive)[:300]}"
    )
    positive_rows = _jdbc_rows(positive)
    assert len(positive_rows) == 1 and positive_rows[0][0].isdigit(), (
        f"positive control: the JDBC run must return the one aggregate row; got {positive_rows}"
    )

    # ---- the negative: one thing changed, setQueryTimeout -----------------------------------
    marker = ctx.unique_name("mk")
    payload = _run_java(
        ctx,
        ws,
        "Probe",
        _PROBE_JAVA,
        args=(0, _QUERY_TIMEOUT_S),
        props=_driver_properties(ctx, out, extra={"WorkGroup": workgroup}),
        sql=sql_of(marker),
    )
    assert payload.get("ok") is False, (
        f"setQueryTimeout({_QUERY_TIMEOUT_S}) must make the driver RAISE, not return a result set: "
        f"the probe reported ok={payload.get('ok')} rowCount={payload.get('rowCount')} after "
        f"{payload.get('elapsedMillis')}ms"
    )
    assert payload.get("rowsBeforeError") == 0, (
        f"the client must receive NO rows before the timeout fires -- a driver that hands over rows "
        f"and then raises has delivered a truncated answer; it delivered "
        f"{payload.get('rowsBeforeError')}"
    )
    detail = f"{payload.get('errorClass')} / {str(payload.get('causeChain'))[:200]}"
    # The exception class is deterministic client-side driver behaviour, so it is asserted exactly.
    assert payload.get("errorClass") == "java.sql.SQLTimeoutException", (
        f"setQueryTimeout({_QUERY_TIMEOUT_S}) on the AthenaJDBC 3.8.1 driver must raise "
        f"java.sql.SQLTimeoutException; it raised {detail!r}"
    )
    assert "timed out" in str(payload.get("message", "")).lower(), (
        f"the SQLTimeoutException's own message must name the timeout it performed; got "
        f"{payload.get('message')!r}"
    )

    # ---- terminal assertion at the destination, via a different operation -------------------
    execution = _execution_for_marker(athena, workgroup, marker)
    qid = execution["QueryExecutionId"]
    state = _await_cancelled(athena, qid)
    reason = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"].get(
        "StateChangeReason"
    )
    assert state == "CANCELLED", (
        f"a driver-side query timeout must reach Athena as a cancel, so execution {qid} must be "
        f"CANCELLED; it is {state} ({reason!r})"
    )
    assert payload.get("queryExecutionId") == qid, (
        f"the driver must report the id of the execution it cancelled: it said "
        f"{payload.get('queryExecutionId')!r}, the marker resolves to {qid!r} (unwrap error "
        f"{payload.get('queryExecutionIdError')!r})"
    )

    # ---- the effect is absent, on two observables, over a calibrated window -----------------
    # A single listing straight after the cancel would also pass against a target that had simply
    # not written the object yet, so the window is 3x the latency measured above.
    hold = min(max(3 * object_latency, _ABSENCE_HOLD_FLOOR), _ABSENCE_HOLD_CAP)
    _assert_no_result_object(s3, results_bucket, prefix, qid, hold)
    code, message = _error(
        lambda: athena.get_query_results(QueryExecutionId=qid),
        f"GetQueryResults on the cancelled execution {qid}",
    )
    assert code == "InvalidRequestException", (
        f"a cancelled execution must refuse GetQueryResults with InvalidRequestException (the code "
        f"behavioral/athena/check_stop_query_execution_cancels_and_blocks_results.py and "
        f"check_get_query_results_rejects_failed_query.py assert for the API-initiated form); got "
        f"{code!r}"
    )
    assert message == "Could not find results", repr(message)


def _result_keys(s3, bucket, prefix, qid):
    """Every object key under *prefix* that belongs to execution *qid*.

    Athena names its artifacts `<qid>.csv`, `<qid>.csv.metadata` and `<qid>.txt`, so membership is
    decided by the id and not by a guessed suffix.
    """
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys.extend(o["Key"] for o in page.get("Contents", []) if qid in o["Key"])
    return sorted(keys)


def _result_object_latency_s(s3, bucket, prefix, qid, timeout_s=_RESULT_OBJECT_TIMEOUT_S):
    """Seconds until the result object for a SUCCEEDED *qid* becomes listable; raises if never.

    The 0.5s floor keeps a fast write from producing a zero-length absence hold.
    """
    started = time.monotonic()
    deadline = started + timeout_s
    while time.monotonic() < deadline:
        if _result_keys(s3, bucket, prefix, qid):
            return max(time.monotonic() - started, 0.5)
        time.sleep(2.0)
    raise AssertionError(
        f"a SUCCEEDED query must write its result object under {prefix}: nothing containing {qid} "
        f"was listable within {timeout_s}s, so the absence assertion has no control to calibrate "
        f"against and this check cannot conclude anything"
    )


def _assert_no_result_object(s3, bucket, prefix, qid, hold):
    """Hold the absence of *qid*'s result object for *hold* seconds, re-listing throughout.

    Every read must be empty, so an object that appears late fails the check.
    """
    deadline = time.monotonic() + hold
    reads = 0
    while True:
        keys = _result_keys(s3, bucket, prefix, qid)
        reads += 1
        assert not keys, (
            f"an aborted execution must leave no result object under {prefix}; read {reads} of the "
            f"{hold:.0f}s absence window found {keys} for {qid}"
        )
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(2.0, remaining))


def _error(call, what):
    """The AWS (error code, message) *call* raises, or RAISE if it unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"{what} must be refused; it succeeded and returned {str(result)[:200]}")


def _await_cancelled(athena, qid, timeout_s=_CANCEL_VISIBLE_TIMEOUT_S, interval_s=2.0):
    """Wait for *qid* to reach a TERMINAL state, bounded, and return it.

    The driver's cancel is a StopQueryExecution, which is asynchronous, so CANCELLED is not
    instantaneous. Returns whatever terminal state was reached, so the caller names a wrong one.
    """
    terminal = ("SUCCEEDED", "FAILED", "CANCELLED")
    deadline = time.monotonic() + timeout_s
    state = None
    while time.monotonic() < deadline:
        state = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]["State"]
        if state in terminal:
            return state
        time.sleep(interval_s)
    raise AssertionError(
        f"execution {qid} never reached a terminal state within {timeout_s}s of the driver's "
        f"cancel (last={state}), so the JDBC query timeout did not stop the query"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
