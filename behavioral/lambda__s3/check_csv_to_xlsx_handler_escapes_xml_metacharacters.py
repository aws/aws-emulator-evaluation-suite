"""csv-to-xlsx-handler-escapes-xml-metacharacters."""

from __future__ import annotations

import csv
import io
import json
import re
import time
import zipfile


from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "csv-to-xlsx-handler-escapes-xml-metacharacters"
GROUP = "data-plane"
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
#: succeeded, and printing [LEAK] for it would make every check that deletes its own resources on the
#: happy path look like it leaked.
_ABSENT_CODES = ("NotFound", "NoSuchEntity", "NoSuchBucket", "ResourceNotFoundException")


def _swallow(fn, what):
    """Run a teardown step; raises unless the target is already gone.

    Only the resource's own not-found codes mean the delete succeeded; everything else re-raises
    so a failed delete is recorded as a cleanup failure instead of passing as clean.
    """
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if any(code.endswith(a) or code == a for a in _ABSENT_CODES):
            return
        raise AssertionError(f"teardown failed: {what}: {exc}") from exc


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
        _swallow(lambda p=pol: iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"]),
                 f"detach {pol['PolicyArn']} from {name}")
    for pol_name in inline:
        _swallow(lambda n=pol_name: iam.delete_role_policy(RoleName=name, PolicyName=n),
                 f"delete inline {pol_name} on {name}")
    _swallow(lambda: iam.delete_role(RoleName=name), f"delete role {name}")


def _zip_source(source):
    """The Lambda deployment package, built in process.

    No asset and no layer: a function that referenced Code.S3Bucket/S3Key would point at a
    bootstrap bucket that does not exist in this account, failing on real AWS with a NoSuchKey
    unrelated to the conversion behavior under test.
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", source)
    return buf.getvalue()


def _create_function(ctx, name, role_arn, source, *, env=None, vpc=None, timeout=30):
    """create_function with the bounded retry a fresh role needs, plus its teardown.

    A role is not immediately assumable by Lambda, so CreateFunction can fail
    InvalidParameterValueException ("The role defined for the function cannot be assumed by
    Lambda") until the trust relationship propagates; this retries until it does.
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
    ctx.on_cleanup(lambda: _swallow(lambda: lam.delete_function(FunctionName=name),
                                    f"delete function {name}"))
    created, _tries = _retry_client_error(
        lambda: lam.create_function(**kwargs),
        codes=("InvalidParameterValueException",), timeout_s=180.0,
        description=f"create_function {name} (role assumable by Lambda)")
    return created


def _reap_log_group(ctx, name, rounds=3, window_s=12.0):
    """Delete a Lambda log group until a window passes with no reappearance; raises otherwise.

    Bounded, so a target that recreates it forever is reported as a cleanup failure rather than
    hanging or passing as clean.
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
    """A bucket in ctx.region, with S3's teardown."""
    s3 = ctx.client("s3")
    name = _xname(ctx, kind)
    kwargs = {"Bucket": name}
    # us-east-1 is S3's default: CreateBucket rejects an explicit LocationConstraint for it.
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
    """Paginated: the bucket may hold more objects than fit in one page."""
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


#: The converter function source, inlined so the deployment package can be built in process without
#: a bucket asset reference, and hand-built from `zipfile` so the package carries no third-party code.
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

#: The prefix the handler writes every converted object under.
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

#: A CSV whose values need every escape the handler implements: a quoted comma, the three XML
#: metacharacters and an escaped double quote.
_CSV = 'id,name,note\n1,"a,b",x<y & z\n2,plain,"say ""hi"""\n'


@tags("axis:happy-path", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The handler's XLSX output round-trips the source CSV's cells, and the worksheet XML carries
    escaped entities for '<', '&' and '"' rather than the raw characters — a workbook that skips
    escaping is malformed XML no reader can open.
    """
    s3, lam = ctx.client("s3"), ctx.client("lambda")
    bucket = _create_bucket(ctx, "etl")
    pipe = _pipeline(ctx, bucket)

    raw_key = "raw/escapes.csv"
    s3.put_object(Bucket=bucket, Key=raw_key, Body=_CSV.encode())
    resp = lam.invoke(FunctionName=pipe["name"], Payload=json.dumps({"Records": [
        {"s3": {"bucket": {"name": bucket}, "object": {"key": raw_key}}}]}).encode())
    body = resp["Payload"].read().decode()
    assert resp.get("FunctionError") is None, (
        f"the conversion invocation failed: {resp.get('FunctionError')!r} {body!r}"
    )
    written = json.loads(body)["written"]
    out_key = _out_key(_OUTPUT_PREFIX, raw_key)
    assert written == [out_key], (
        f"the handler reports it wrote {written!r}, expected exactly {[out_key]!r}"
    )

    head = s3.head_object(Bucket=bucket, Key=out_key)
    assert head["ContentType"] == _XLSX_MEDIA_TYPE, (
        f"{out_key} carries ContentType {head.get('ContentType')!r}, expected the OOXML media type "
        f"{_XLSX_MEDIA_TYPE!r}"
    )
    workbook = s3.get_object(Bucket=bucket, Key=out_key)["Body"].read()
    parts = _opc_parts(workbook)
    assert {"[Content_Types].xml", "_rels/.rels", "xl/workbook.xml",
            "xl/_rels/workbook.xml.rels", "xl/worksheets/sheet1.xml"} == parts, (
        f"{out_key} must be a five-part OPC package; its zip entries are {sorted(parts)!r}. A CSV "
        f"renamed to .xlsx is not a valid zip and lands on an empty set"
    )

    # The data, compared against the SOURCE fetched at run time rather than against the literal
    # above: that is what makes a handler edited to emit a constant workbook fail here.
    source = s3.get_object(Bucket=bucket, Key=raw_key)["Body"].read().decode()
    expected_rows = list(csv.reader(io.StringIO(source)))
    assert _sheet_rows(workbook) == expected_rows, (
        f"{out_key} holds cells {_sheet_rows(workbook)!r} but {raw_key} parses to "
        f"{expected_rows!r} — a quoted comma is ONE cell, and a workbook that splits it has lost "
        f"the source's structure"
    )
    assert expected_rows[1][1] == "a,b", (
        f"the fixture must exercise the quoted-comma case; row 2 parses to {expected_rows[1]!r}"
    )

    # And the worksheet XML carries ENTITIES, not the raw metacharacters.
    sheet = _raw_sheet_xml(workbook)
    assert b"x&lt;y &amp; z" in sheet, (
        f"the worksheet part must escape < and & as entities; the cell text is missing from "
        f"{sheet[:400]!r}"
    )
    assert b"say &quot;hi&quot;" in sheet, (
        f"the worksheet part must escape the double quote as &quot;; got {sheet[:400]!r}"
    )
    assert b"x<y & z" not in sheet, (
        f"a raw '<' inside cell text makes the worksheet part malformed XML that no reader opens; "
        f"the part is {sheet[:400]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
