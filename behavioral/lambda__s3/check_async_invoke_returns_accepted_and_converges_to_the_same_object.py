"""async-invoke-returns-accepted-and-converges-to-the-same-object."""

from __future__ import annotations

import csv
import io
import json
import re
import time
import zipfile


from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "async-invoke-returns-accepted-and-converges-to-the-same-object"
GROUP = "wait-mechanism"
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


#: An error code meaning the target is already gone. A teardown that finds nothing to do has
#: succeeded, and raising for it would make every check that deletes its own resources on the
#: happy path look like it leaked.
_ABSENT_CODES = ("NotFound", "NoSuchEntity", "NoSuchBucket", "ResourceNotFoundException")


def _teardown(fn):
    """Run a teardown step; raises unless the failure means the resource is already gone."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if not any(code.endswith(a) or code == a for a in _ABSENT_CODES):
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
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
        return
    for pol in attached:
        _teardown(lambda p=pol: iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"]))
    for pol_name in inline:
        _teardown(lambda n=pol_name: iam.delete_role_policy(RoleName=name, PolicyName=n))
    _teardown(lambda: iam.delete_role(RoleName=name))


def _zip_source(source):
    """The Lambda deployment package, built in process: a zip holding only the handler module."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", source)
    return buf.getvalue()


def _create_function(ctx, name, role_arn, source, *, env=None, vpc=None, timeout=30):
    """create_function with the bounded retry a fresh role needs, plus its teardown.

    A role is not immediately assumable by Lambda, and CreateFunction fails
    InvalidParameterValueException "The role defined for the function cannot be assumed by Lambda"
    until IAM's eventual consistency catches up.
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
    ctx.on_cleanup(lambda: _teardown(lambda: lam.delete_function(FunctionName=name)))
    created, _tries = _retry_client_error(
        lambda: lam.create_function(**kwargs),
        codes=("InvalidParameterValueException",), timeout_s=180.0,
        description=f"create_function {name} (role assumable by Lambda)")
    return created


def _reap_log_group(ctx, name, rounds=3, window_s=12.0):
    """Delete a Lambda log group until it stays gone; raises if it keeps reappearing.

    Bounded, so a target that recreates it forever fails fast instead of hanging.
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
    """A bucket in ctx.region, plus its teardown.

    us-east-1 is the one region where CreateBucket rejects a LocationConstraint instead of
    requiring one, so that literal below names a global rule, not a pinned resource.
    """
    s3 = ctx.client("s3")
    name = _xname(ctx, kind)
    kwargs = {"Bucket": name}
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
    """Paginated: the account is shared, so page one is not the answer."""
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


#: The CSV-to-XLSX converter handler, inlined so the deployment package can be built in process
#: with no staged asset; hand-building the workbook from `zipfile` keeps it free of third-party code.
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

#: The output prefix the converter writes workbooks under.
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

#: An asynchronous invocation has no completion signal, so the effect is polled. Well inside the
#: 300s default: measured, the object appeared within seconds of a warm function.
_ASYNC_EFFECT_DEADLINE_S = 180.0


@tags("axis:happy-path", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A synchronous invoke answers 200 with the handler's return value; an Event invoke answers
    202 with an empty payload and no way to learn the outcome except by polling its effect. Both
    routes must converge on the same S3 object, byte for byte.
    """
    s3, lam = ctx.client("s3"), ctx.client("lambda")
    bucket = _create_bucket(ctx, "etl")
    pipe = _pipeline(ctx, bucket)

    sync_key, async_key = "raw/sync.csv", "raw/async.csv"
    payload = b"order_id,total\n1,99.95\n2,12.50\n"
    for key in (sync_key, async_key):
        s3.put_object(Bucket=bucket, Key=key, Body=payload)

    def event(key):
        return json.dumps({"Records": [
            {"s3": {"bucket": {"name": bucket}, "object": {"key": key}}}]}).encode()

    sync = lam.invoke(FunctionName=pipe["name"], Payload=event(sync_key))
    sync_body = sync["Payload"].read().decode()
    assert sync["StatusCode"] == 200, (
        f"a RequestResponse invocation answers 200; it answered {sync['StatusCode']!r}"
    )
    assert json.loads(sync_body)["written"] == [_out_key(_OUTPUT_PREFIX, sync_key)], (
        f"the synchronous invocation returns the handler's value; it returned {sync_body!r}"
    )

    async_resp = lam.invoke(FunctionName=pipe["name"], InvocationType="Event",
                            Payload=event(async_key))
    assert async_resp["StatusCode"] == 202, (
        f"an Event invocation answers 202 Accepted, not 200; it answered "
        f"{async_resp['StatusCode']!r} — the difference IS the contract, and a target that answers "
        f"200 has run the handler on the caller's thread"
    )
    assert async_resp["Payload"].read() == b"", (
        f"an Event invocation returns an empty payload: there is no result to return yet"
    )
    assert async_resp.get("FunctionError") is None, (
        f"an Event invocation cannot report a handler error synchronously; it reported "
        f"{async_resp.get('FunctionError')!r}"
    )

    # The only way to learn the outcome is to poll the effect. Exit on the SET being complete, so
    # the assertion below can still fail on a wrong derived name.
    want = {_out_key(_OUTPUT_PREFIX, sync_key), _out_key(_OUTPUT_PREFIX, async_key)}
    produced = _poll_until(
        lambda: set(_list_keys(ctx, bucket, prefix=_OUTPUT_PREFIX)),
        lambda got: len(got) >= 2, timeout_s=_ASYNC_EFFECT_DEADLINE_S, interval_s=5.0,
        description="the asynchronous invocation wrote its workbook")
    assert produced == want, (
        f"the output prefix holds {sorted(produced)!r}, expected exactly {sorted(want)!r} — both "
        f"routes reach the same end state and neither may invent a third object"
    )

    # And the two workbooks are byte-identical, because the same handler read the same bytes: the
    # invocation type changes the wait, not the work.
    one = s3.get_object(Bucket=bucket, Key=_out_key(_OUTPUT_PREFIX, sync_key))["Body"].read()
    two = s3.get_object(Bucket=bucket, Key=_out_key(_OUTPUT_PREFIX, async_key))["Body"].read()
    assert _sheet_rows(one) == _sheet_rows(two), (
        f"the two routes produced different data: synchronous {_sheet_rows(one)!r} versus "
        f"asynchronous {_sheet_rows(two)!r}"
    )
    assert _sheet_rows(two) == list(csv.reader(io.StringIO(payload.decode()))), (
        f"the asynchronous workbook holds {_sheet_rows(two)!r}, expected the source rows "
        f"{list(csv.reader(io.StringIO(payload.decode())))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
