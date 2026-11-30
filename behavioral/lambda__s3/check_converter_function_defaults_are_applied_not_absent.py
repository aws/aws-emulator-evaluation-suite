"""converter-function-defaults-are-applied-not-absent."""

from __future__ import annotations

import io
import json
import time
import zipfile


from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "converter-function-defaults-are-applied-not-absent"
GROUP = "config-round-trip"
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


def _teardown(undo, *not_found):
    """Run undo(); treat the resource's own not_found codes as already-gone, raise everything else."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in not_found:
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
    """The Lambda deployment package, built in process.

    No asset and no layer: a CDK-synthesised function references Code.S3Bucket/S3Key in a CDK
    bootstrap bucket this account never created, and the reference fails on real AWS with a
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
    until the role propagates, so the retry has to live here.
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


def _reap_log_group(ctx, name, reads=3, interval_s=4.0, budget_s=180.0):
    """Delete a Lambda log group until *reads* consecutive reads find it absent.

    A stream buffered by an invocation that already returned can flush after the delete and
    recreate the group, so one delete is one round, not a teardown. Raises if it is still coming
    back when the budget runs out.
    """
    logs = ctx.client("logs")
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = [g["logGroupName"] for g in logs.describe_log_groups(
            logGroupNamePrefix=name).get("logGroups") or []]
        if name in groups:
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group {name} still present after {budget_s}s of deletes; "
                    f"{absent} consecutive clean read(s)"
                )
            time.sleep(interval_s)


def _wait_active(ctx, name, timeout_s=300.0):
    """Poll until the function reports Active. A VPC attachment is the slow case."""
    return _poll_until(
        lambda: ctx.client("lambda").get_function_configuration(FunctionName=name)["State"],
        lambda s: s == "Active", timeout_s=timeout_s, interval_s=5.0,
        description=f"function {name} Active")


def _create_bucket(ctx, kind="bucket"):
    """A bucket with the LocationConstraint a non-us-east-1 region requires, plus its teardown."""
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


#: The converter, inlined so the deployment package can be built in process: a CDK-synthesised
#: function references a bootstrap asset this account never created, and hand-building the
#: workbook from `zipfile` keeps the package free of third-party code.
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

#: The output prefix the handler reads from its own environment variable.
_OUTPUT_PREFIX = "converted/"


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


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every field CreateFunction never set reads back present with its documented default, while
    VpcConfig — genuinely never configured — stays absent: an emulator that fills VpcConfig or
    omits a default has changed how the function runs while looking correct in a diff.
    """
    lam = ctx.client("lambda")
    bucket = _create_bucket(ctx, "etl")
    pipe = _pipeline(ctx, bucket)

    cfg = lam.get_function_configuration(FunctionName=pipe["name"])
    assert cfg["MemorySize"] == 128, (
        f"MemorySize reads {cfg.get('MemorySize')!r}; nothing set it, so Lambda's 128 MB default "
        f"must be present and applied"
    )
    assert cfg["EphemeralStorage"] == {"Size": 512}, (
        f"EphemeralStorage reads {cfg.get('EphemeralStorage')!r}, expected the 512 MB default as a "
        f"present structure"
    )
    assert cfg["PackageType"] == "Zip", (
        f"PackageType reads {cfg.get('PackageType')!r}; a ZipFile deployment is 'Zip', and the field "
        f"is never absent"
    )
    assert cfg["Architectures"] == ["x86_64"], (
        f"Architectures reads {cfg.get('Architectures')!r}, expected the x86_64 default as a list"
    )
    assert cfg["TracingConfig"] == {"Mode": "PassThrough"}, (
        f"TracingConfig reads {cfg.get('TracingConfig')!r}, expected PassThrough"
    )
    assert cfg["SnapStart"] == {"ApplyOn": "None", "OptimizationStatus": "Off"}, (
        f"SnapStart reads {cfg.get('SnapStart')!r}; an unconfigured function reports both fields "
        f"explicitly off"
    )
    assert cfg["LoggingConfig"] == {"LogFormat": "Text",
                                    "LogGroup": f"/aws/lambda/{pipe['name']}"}, (
        f"LoggingConfig reads {cfg.get('LoggingConfig')!r}; the default log format is Text and the "
        f"default group is derived from the function name — that derivation is where output lands"
    )
    # The values that WERE sent survive.
    assert cfg["Timeout"] == 60, (
        f"Timeout reads {cfg.get('Timeout')!r}, expected the 60 that was sent (the Lambda default "
        f"is 3, so this is the declared value and not a coincidence)"
    )
    assert cfg["Environment"] == {"Variables": {"OUTPUT_PREFIX": _OUTPUT_PREFIX}}, (
        f"Environment reads {cfg.get('Environment')!r}; the handler reads OUTPUT_PREFIX from it and "
        f"a nested structure must stay nested"
    )
    assert cfg["Handler"] == "lambda_function.handler", (
        f"Handler reads {cfg.get('Handler')!r} — the module name comes from the zip entry"
    )
    # An omission stays an omission.
    assert cfg.get("VpcConfig") is None, (
        f"no VpcConfig was sent, so none must come back; it reads {cfg.get('VpcConfig')!r}. A "
        f"populated VpcConfig means the function runs somewhere the caller never asked for"
    )
    assert cfg["State"] == "Active" and cfg["LastUpdateStatus"] == "Successful", (
        f"a function that finished creating reports Active/Successful; it reads "
        f"{cfg['State']!r}/{cfg.get('LastUpdateStatus')!r}"
    )
    assert cfg["CodeSize"] > 0, (
        f"CodeSize reads {cfg.get('CodeSize')!r}; the in-process zip is not empty"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
