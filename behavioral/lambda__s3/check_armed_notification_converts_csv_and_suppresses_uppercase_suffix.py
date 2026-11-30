"""armed-notification-converts-csv-and-suppresses-uppercase-suffix."""

from __future__ import annotations

import csv
import io
import json
import re
import time
import zipfile


from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "armed-notification-converts-csv-and-suppresses-uppercase-suffix"
GROUP = "eventing"
SERVICES = ['lambda', 's3']


_XSVC_PREFIX = "sim2real-xsvc-"


def _tags_kv():
    return [{"Key": "sim2real", "Value": "streaming-and-iot"},
            {"Key": "sim2real:managed", "Value": "true"}]


def _xname(ctx, kind):
    """A unique resource name: sim2real-xsvc-<kind>-<uuid>."""
    return ctx.unique_name(f"{_XSVC_PREFIX}{kind}-")


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result, or raise."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _err_code(fn):
    """The AWS error code fn() raises.

    Raises when the call SUCCEEDS rather than returning a falsy sentinel.
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _retry_client_error(fn, *, codes, timeout_s=120.0, interval_s=5.0, description="call"):
    """Call fn() until it stops raising one of *codes*, with a bounded deadline.

    A propagation window, never a bare sleep: a freshly created role is not immediately assumable
    by Lambda, and a freshly added Lambda resource policy is not immediately visible to S3's
    destination validator. The deadline is the assertion.
    """
    deadline = time.monotonic() + timeout_s
    tries = 0
    while True:
        tries += 1
        try:
            return fn(), tries
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in codes or time.monotonic() >= deadline:
                raise AssertionError(
                    f"{description} still failing with {code} after {timeout_s}s: {exc}"
                ) from exc
        time.sleep(interval_s)


def _teardown(fn, *not_found_codes):
    """Run a teardown step; return on the resource's own not-found codes, raise everything else."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] in not_found_codes:
            return
        raise


def _create_role(ctx, service, *, managed=(), inline=None, kind="role"):
    """Create an IAM role trusted by *service*, register its teardown, return {name, arn}."""
    iam = ctx.client("iam")
    name = _xname(ctx, kind)
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=_tags_kv(),
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))
    for pol in managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=pol)
    if inline is not None:
        iam.put_role_policy(RoleName=name, PolicyName="inline",
                            PolicyDocument=json.dumps(inline))
    return {"name": name, "arn": arn}


def _delete_role(ctx, name):
    """Detach the managed policies and drop the inline ones first — IAM refuses otherwise."""
    iam = ctx.client("iam")
    try:
        attached = iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]
        inline = iam.list_role_policies(RoleName=name)["PolicyNames"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            return
        raise
    for pol in attached:
        _teardown(lambda p=pol: iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"]),
                  "NoSuchEntity")
    for pol_name in inline:
        _teardown(lambda n=pol_name: iam.delete_role_policy(RoleName=name, PolicyName=n),
                  "NoSuchEntity")
    _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")


def _zip_source(source):
    """The Lambda deployment package: a ZipFile built in process, with no S3 asset to resolve."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", source)
    return buf.getvalue()


def _create_function(ctx, name, role_arn, source, *, env=None, vpc=None, timeout=30):
    """create_function with the bounded retry a fresh role needs, plus its teardown.

    A role is not immediately assumable by Lambda, and CreateFunction then fails
    InvalidParameterValueException "The role defined for the function cannot be assumed by
    Lambda" until the trust relationship propagates.
    """
    lam = ctx.client("lambda")
    kwargs = dict(FunctionName=name, Runtime="python3.12", Role=role_arn,
                  Handler="lambda_function.handler", Timeout=timeout,
                  Code={"ZipFile": _zip_source(source)}, Tags={"sim2real": "streaming-and-iot"})
    if env is not None:
        kwargs["Environment"] = {"Variables": env}
    if vpc is not None:
        kwargs["VpcConfig"] = vpc
    # The log group is reaped in its OWN cleanup, registered FIRST so LIFO pops it LAST — after the
    # function is gone, because a stream buffered by an invocation that already returned can be
    # flushed after the delete and RECREATE the group. `delete_function` never removes it.
    ctx.on_cleanup(lambda: _reap_log_group(ctx, f"/aws/lambda/{name}"))
    ctx.on_cleanup(lambda: _teardown(lambda: lam.delete_function(FunctionName=name),
                                     "ResourceNotFoundException"))
    created, _tries = _retry_client_error(
        lambda: lam.create_function(**kwargs),
        codes=("InvalidParameterValueException",), timeout_s=180.0,
        description=f"create_function {name} (role assumable by Lambda)")
    return created


def _reap_log_group(ctx, name, rounds=3, window_s=12.0):
    """Delete a Lambda log group until it stays gone over a window; raises if it keeps reappearing.

    `delete_log_group` can be followed by a buffered stream flush that recreates the group, so one
    delete is one round, not a teardown.
    """
    logs = ctx.client("logs")
    for _ in range(rounds):
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        deadline, back = time.monotonic() + window_s, False
        while time.monotonic() < deadline:
            groups = [g["logGroupName"] for g in logs.describe_log_groups(
                logGroupNamePrefix=name).get("logGroups") or []]
            if name in groups:
                back = True
                break
            time.sleep(4.0)
        if not back:
            return
    raise AssertionError(f"log group {name} kept reappearing after {rounds} deletes")


def _wait_active(ctx, name, timeout_s=300.0):
    """Poll until the function reports Active. A VPC attachment is the slow case."""
    return _poll_until(
        lambda: ctx.client("lambda").get_function_configuration(FunctionName=name)["State"],
        lambda s: s == "Active", timeout_s=timeout_s, interval_s=5.0,
        description=f"function {name} Active")


def _create_bucket(ctx, kind="bucket"):
    """A bucket with its teardown, and the LocationConstraint S3 requires outside us-east-1."""
    s3 = ctx.client("s3")
    name = _xname(ctx, kind)
    kwargs = {"Bucket": name}
    # us-east-1 is S3's default location and rejects an explicit LocationConstraint naming itself,
    # so it is the one region that must omit it — not a test-region pin.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    return name


def _empty_and_delete_bucket(ctx, bucket):
    """Empty then delete. NoSuchBucket is not a failure — the bucket may already be gone."""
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


def _list_keys(ctx, bucket, prefix=""):
    """Paginated: the bucket can hold more than one page, so page one is not the answer."""
    keys = []
    pages = ctx.client("s3").get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=prefix)
    for page in pages:
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


def _opc_parts(body):
    """The zip entry names in an OPC package, or an empty set when it is not a zip at all."""
    try:
        with zipfile.ZipFile(io.BytesIO(body)) as zf:
            return set(zf.namelist())
    except (zipfile.BadZipFile, OSError):
        return set()


#: `xl/worksheets/sheet1.xml` is read with two literal patterns rather than an XML parser because
#: the producer is this check's own handler source, whose cells are always
#: `<c ...><is><t>TEXT</t></is>` inline strings — no shared-string table, no attributes on `<t>`,
#: no nesting. Exact over a known producer, and it keeps the check to the standard library.
_ROW_RE = re.compile(rb"<row\b[^>]*>(.*?)</row>", re.S)
_TEXT_RE = re.compile(rb"<t(?:\s[^>]*)?>(.*?)</t>", re.S)
_UNESCAPE = (("&quot;", '"'), ("&gt;", ">"), ("&lt;", "<"), ("&amp;", "&"))


def _sheet_rows(body):
    """Every worksheet row as its inline-string cell texts — the workbook's DATA, not its shape."""
    if "xl/worksheets/sheet1.xml" not in _opc_parts(body):
        return []
    with zipfile.ZipFile(io.BytesIO(body)) as zf:
        xml = zf.read("xl/worksheets/sheet1.xml")
    rows = []
    for row in _ROW_RE.findall(xml):
        cells = []
        for raw in _TEXT_RE.findall(row):
            text = raw.decode()
            for entity, char in _UNESCAPE:
                text = text.replace(entity, char)
            cells.append(text)
        rows.append(cells)
    return rows


def _raw_sheet_xml(body):
    """The worksheet part's bytes, so an escaping claim can be made about the XML itself."""
    with zipfile.ZipFile(io.BytesIO(body)) as zf:
        return zf.read("xl/worksheets/sheet1.xml")


#: The CSV-to-XLSX converter, inlined so the deployment package can be built in process:
#: hand-building the workbook from `zipfile` keeps the package free of third-party code and of any
#: S3 asset reference to resolve.
_HANDLER_SRC = r"""
import csv, io, os, urllib.parse, zipfile
import boto3

s3 = boto3.client("s3")
OUTPUT_PREFIX = os.environ.get("OUTPUT_PREFIX", "converted/")


def _esc(v):
    return (str(v).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def _xlsx_bytes(rows):
    row_xml = []
    for r, row in enumerate(rows, start=1):
        cells = []
        for c, val in enumerate(row):
            ref = "%s%d" % (chr(ord("A") + c), r)
            cells.append('<c r="%s" t="inlineStr"><is><t>%s</t></is></c>' % (ref, _esc(val)))
        row_xml.append('<row r="%d">' % r + "".join(cells) + "</row>")
    sheet = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
             '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
             "<sheetData>" + "".join(row_xml) + "</sheetData></worksheet>")
    ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
          '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
          '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
          "</Types>")
    rr = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
          '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
          '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
          "</Relationships>")
    wb = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
          '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
          'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
          '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>')
    wbr = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
           '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
           '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
           "</Relationships>")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", ct)
        zf.writestr("_rels/.rels", rr)
        zf.writestr("xl/workbook.xml", wb)
        zf.writestr("xl/_rels/workbook.xml.rels", wbr)
        zf.writestr("xl/worksheets/sheet1.xml", sheet)
    return buf.getvalue()


def handler(event, context):
    written = []
    for record in event.get("Records", []):
        bucket = record["s3"]["bucket"]["name"]
        key = urllib.parse.unquote_plus(record["s3"]["object"]["key"])
        if not key.startswith("raw/") or not key.lower().endswith(".csv"):
            continue
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode("utf-8")
        rows = list(csv.reader(io.StringIO(body)))
        base = key[len("raw/"):].rsplit("/", 1)[-1]
        out_name = base[:-4] if base.lower().endswith(".csv") else base
        out_key = "%s%s.xlsx" % (OUTPUT_PREFIX, out_name)
        s3.put_object(Bucket=bucket, Key=out_key, Body=_xlsx_bytes(rows),
                      ContentType="application/vnd.openxmlformats-officedocument"
                                  ".spreadsheetml.sheet")
        written.append(out_key)
    return {"ok": True, "written": written}
"""

#: The OOXML media type the handler stamps on every object it writes.
_XLSX_MEDIA_TYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"

#: The prefix the handler writes converted workbooks under.
_OUTPUT_PREFIX = "converted/"


def _out_key(prefix, key):
    """The output key the handler DERIVES from an input key: <prefix><basename-stem>.xlsx.

    Recomputed here rather than frozen, so the expectation tracks what ListObjectsV2 returned.
    """
    base = key.rsplit("/", 1)[-1]
    stem = base[:-4] if base.lower().endswith(".csv") else base
    return f"{prefix}{stem}.xlsx"


def _pipeline(ctx, bucket):
    """The converter function, its role and its S3 invoke permission. Returns {name, arn}."""
    role = _create_role(
        ctx, "lambda.amazonaws.com", kind="conv-role",
        managed=("arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",),
        inline={"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"}]})
    name = _xname(ctx, "conv")
    created = _create_function(ctx, name, role["arn"], _HANDLER_SRC,
                               env={"OUTPUT_PREFIX": _OUTPUT_PREFIX}, timeout=60)
    _wait_active(ctx, name)
    return {"name": name, "arn": created["FunctionArn"], "role": role}

#: MEASURED: an S3 notification config change takes 300-330s to arm (AWS documents "usually about
#: five minutes" and bounds it nowhere), and events that fire before it arms are DROPPED and never
#: redelivered — so the loop below uploads a NEW key every round rather than waiting on one. 600s is
#: the deadline; declaring it above 300 is also what lifts this suite's wrapper timeout to 1800s.
_PROPAGATION_DEADLINE_S = 600.0
_PROPAGATION_ROUND_S = 15.0
#: The absence window opens only AFTER the positive control has arrived, so the pipeline is known
#: live and known to have drained an event. S3 event delivery is unordered, so "uploaded earlier" is
#: not "delivered earlier" and time alone is never the barrier.
_ABSENCE_WINDOW_S = 60.0


@tags("axis:negative-delivery", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """An object uploaded under raw/ once the notification is armed converts with no further API
    call, and a case-mismatched suffix (.CSV vs filter suffix=.csv) is suppressed by S3's literal,
    case-sensitive filter even though the handler's own .lower().endswith('.csv') would accept it.
    """
    s3, lam = ctx.client("s3"), ctx.client("lambda")
    bucket = _create_bucket(ctx, "etl")
    pipe = _pipeline(ctx, bucket)
    token = _xname(ctx, "probe").rsplit("-", 1)[-1]

    lam.add_permission(FunctionName=pipe["name"], StatementId="s3invoke",
                       Action="lambda:InvokeFunction", Principal="s3.amazonaws.com",
                       SourceArn=f"arn:aws:s3:::{bucket}")
    _put, tries = _retry_client_error(
        lambda: s3.put_bucket_notification_configuration(
            Bucket=bucket, NotificationConfiguration={"LambdaFunctionConfigurations": [{
                "LambdaFunctionArn": pipe["arn"], "Events": ["s3:ObjectCreated:*"],
                "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": "raw/"},
                                                   {"Name": "suffix", "Value": ".csv"}]}}}]}),
        codes=("InvalidArgument",), timeout_s=180.0,
        description="the notification configuration was accepted")
    print(f"  [validation] configuration accepted on try {tries}", flush=True)

    body = b"id,name,value\n1,alpha,100\n2,beta,200\n"
    before = set(_list_keys(ctx, bucket, prefix=_OUTPUT_PREFIX))
    assert before == set(), (
        f"nothing has been converted yet, so the output prefix must be empty; it holds {before!r}"
    )

    expected, suppressed = [], []
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    rounds, observed, latency = 0, None, None
    while time.monotonic() < deadline:
        rounds += 1
        # The filter-suppressed key goes up FIRST, so the positive's arrival bounds its wait.
        upper = f"raw/{token}-case{rounds}.CSV"
        s3.put_object(Bucket=bucket, Key=upper, Body=body)
        suppressed.append(_out_key(_OUTPUT_PREFIX, upper))
        # A nested key under raw/ MUST match: prefix is a string match, not a directory boundary.
        nested = f"raw/nested/{token}-deep{rounds}.csv"
        flat = f"raw/{token}-fresh{rounds}.csv"
        expected += [_out_key(_OUTPUT_PREFIX, nested), _out_key(_OUTPUT_PREFIX, flat)]
        uploaded_at = time.monotonic()
        s3.put_object(Bucket=bucket, Key=nested, Body=body)
        s3.put_object(Bucket=bucket, Key=flat, Body=body)
        round_end = time.monotonic() + _PROPAGATION_ROUND_S
        while time.monotonic() < round_end:
            time.sleep(5.0)
            # Exit on ANY new key, never on "the key I predicted appeared" — gating on the
            # prediction would make the assertion below unable to fail.
            new = set(_list_keys(ctx, bucket, prefix=_OUTPUT_PREFIX)) - before
            if new:
                observed, latency = new, round(time.monotonic() - uploaded_at, 1)
                break
        if observed is not None:
            break
    assert observed is not None, (
        f"no CSV uploaded under raw/ produced any object under {_OUTPUT_PREFIX!r} within "
        f"{_PROPAGATION_DEADLINE_S}s over {rounds} round(s) — the notification never armed, and "
        f"every other criterion in this suite is satisfiable by a direct invoke alone"
    )
    print(f"  [propagation] armed after {rounds} round(s), {latency}s from PutObject to output",
          flush=True)

    assert observed <= set(expected), (
        f"the output prefix gained {sorted(observed - set(expected))!r}, which no upload derives — "
        f"expected only keys from {sorted(set(expected))!r}"
    )
    hit = sorted(observed)
    probe_rows = list(csv.reader(io.StringIO(body.decode())))
    workbook = s3.get_object(Bucket=bucket, Key=hit[0])["Body"].read()
    assert _sheet_rows(workbook) == probe_rows, (
        f"the event-driven path produced {_sheet_rows(workbook)!r}, not the probe CSV's rows "
        f"{probe_rows!r} — the trigger fired but carried the wrong object"
    )
    assert _opc_parts(workbook) >= {"[Content_Types].xml", "xl/worksheets/sheet1.xml"}, (
        f"{hit[0]!r} is not an OPC package; its zip entries are {sorted(_opc_parts(workbook))!r}"
    )

    # The negative, opened only now: the pipeline is proven live and proven to have drained an event.
    leaked = _watch_absent(ctx, bucket, suppressed, _ABSENCE_WINDOW_S)
    assert leaked == [], (
        f"keys the notification filter must SUPPRESS produced output: {leaked!r}. S3 filter rules "
        f"are literal and case-SENSITIVE, so suffix='.csv' cannot match a '.CSV' key — while the "
        f"handler's own key.lower().endswith('.csv') guard WOULD accept it, which is exactly why "
        f"this key isolates the filter from the handler"
    )

    # And the nested positive: a key deeper under raw/ still matches, because prefix is a string.
    nested_hits = [k for k in _list_keys(ctx, bucket, prefix=_OUTPUT_PREFIX) if "deep" in k]
    assert nested_hits or all("deep" not in k for k in expected), (
        f"a nested key under raw/ must match prefix='raw/'; the outputs are "
        f"{_list_keys(ctx, bucket, prefix=_OUTPUT_PREFIX)!r} against expected {expected!r}"
    )


def _watch_absent(ctx, bucket, keys, window_s):
    """Which of *keys* appear under the output prefix within *window_s*. [] is the negative holding.

    A window, not a single look, and bounded by MEASUREMENT rather than hope: it starts only after
    the positive control has arrived.
    """
    deadline = time.monotonic() + window_s
    while True:
        present = set(_list_keys(ctx, bucket, prefix=_OUTPUT_PREFIX))
        found = [k for k in keys if k in present]
        if found or time.monotonic() >= deadline:
            return found
        time.sleep(5.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
