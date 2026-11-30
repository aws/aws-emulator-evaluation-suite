"""handler-guard-rejects-key-outside-the-raw-prefix."""

from __future__ import annotations

import csv
import io
import json
import re
import time
import zipfile


from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "handler-guard-rejects-key-outside-the-raw-prefix"
GROUP = "validation-boundary"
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
#: succeeded.
_ABSENT_CODES = ("NotFound", "NoSuchEntity", "NoSuchBucket", "ResourceNotFoundException")


def _teardown(fn, *not_found):
    """Run a teardown step; return on its own not-found codes, raise everything else."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if any(code.endswith(a) or code == a for a in (not_found or _ABSENT_CODES)):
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
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
        return
    for pol in attached:
        _teardown(lambda p=pol: iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"]),
                  "NoSuchEntity")
    for pol_name in inline:
        _teardown(lambda n=pol_name: iam.delete_role_policy(RoleName=name, PolicyName=n),
                  "NoSuchEntity")
    _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")


def _zip_source(source):
    """The Lambda deployment package, built in process.

    No asset and no layer: a CDK-synthesised function references Code.S3Bucket/S3Key in a
    bootstrap bucket that does not exist here, and the reference fails on real AWS with a
    NoSuchKey that reads like a fidelity gap.
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", source)
    return buf.getvalue()


def _create_function(ctx, name, role_arn, source, *, env=None, vpc=None, timeout=30):
    """create_function with the bounded retry a fresh role needs, plus its teardown.

    A role is not immediately assumable by Lambda, and CreateFunction then fails
    InvalidParameterValueException "The role defined for the function cannot be assumed by Lambda"
    until the new role has propagated, so the retry has to live here.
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
    """Delete a Lambda log group until *rounds* consecutive windows find it gone.

    Raises if it keeps reappearing, so a target that recreates it forever is a leak, not a pass.
    """
    logs = ctx.client("logs")
    for _ in range(rounds):
        _teardown(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")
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
    """A bucket with the region constraint a non-us-east-1 CreateBucket needs, plus its teardown."""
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

    def _undo():
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)

    _teardown(_undo, "NoSuchBucket")


def _list_keys(ctx, bucket, prefix=""):
    """Paginated: the bucket may span more than one page, so page one is not the answer."""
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


#: The CSV-to-XLSX converter, inlined so the deployment package can be built in process: a
#: CDK-synthesised function references a bootstrap asset that does not exist here, and
#: hand-building the workbook from `zipfile` keeps the package free of third-party code.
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

#: The output prefix the handler writes every converted workbook under.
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


@tags("axis:negative-delivery", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A direct invoke rejects every key that is not raw/*.csv and converts only the one that is.

    The guard holds independently of how a bucket's event notifications are wired, so it pins a
    pipeline-level guarantee rather than the notification filter's own behaviour.
    """
    s3, lam = ctx.client("s3"), ctx.client("lambda")
    bucket = _create_bucket(ctx, "etl")
    pipe = _pipeline(ctx, bucket)

    rejected = ["staging/outside.csv", "outside.csv", "raw2/nearly.csv", "notraw/raw/tricky.csv"]
    accepted = "raw/inside.csv"
    for key in rejected + [accepted]:
        s3.put_object(Bucket=bucket, Key=key, Body=b"a,b\n1,2\n")

    # Every key in one invocation, so the accepted one's arrival bounds the rejected ones' wait:
    # the handler either wrote an output for a key or it did not, in the same synchronous call.
    resp = lam.invoke(FunctionName=pipe["name"], Payload=json.dumps({"Records": [
        {"s3": {"bucket": {"name": bucket}, "object": {"key": k}}}
        for k in rejected + [accepted]]}).encode())
    body = resp["Payload"].read().decode()
    assert resp.get("FunctionError") is None, (
        f"the invocation failed: {resp.get('FunctionError')!r} {body!r}"
    )

    written = json.loads(body)["written"]
    # Positive control, inside the same file and the same call.
    assert written == [_out_key(_OUTPUT_PREFIX, accepted)], (
        f"the handler reports it wrote {written!r}; exactly one key is under raw/ and ends .csv, so "
        f"the only output is {_out_key(_OUTPUT_PREFIX, accepted)!r}"
    )
    produced = _list_keys(ctx, bucket, prefix=_OUTPUT_PREFIX)
    assert produced == [_out_key(_OUTPUT_PREFIX, accepted)], (
        f"the output prefix holds {produced!r}, expected only the converted raw/ key — a key whose "
        f"path merely CONTAINS raw/ (notraw/raw/tricky.csv) is not under the prefix, and neither is "
        f"raw2/"
    )
    # The effect is absent, per rejected key, by the name each WOULD have produced.
    for key in rejected:
        assert _out_key(_OUTPUT_PREFIX, key) not in produced, (
            f"{key!r} must produce nothing, but {_out_key(_OUTPUT_PREFIX, key)!r} exists; the "
            f"outputs are {produced!r}"
        )

    # The accepted key's workbook holds the accepted key's bytes, so the guard let the right one
    # through rather than converting a rejected one under the accepted name.
    workbook = s3.get_object(Bucket=bucket, Key=produced[0])["Body"].read()
    source = s3.get_object(Bucket=bucket, Key=accepted)["Body"].read().decode()
    assert _sheet_rows(workbook) == list(csv.reader(io.StringIO(source))), (
        f"{produced[0]!r} holds {_sheet_rows(workbook)!r}, expected the rows of {accepted!r}: "
        f"{list(csv.reader(io.StringIO(source)))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
