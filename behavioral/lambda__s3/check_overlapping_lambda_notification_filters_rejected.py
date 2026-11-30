"""overlapping-lambda-notification-filters-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile


from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "overlapping-lambda-notification-filters-rejected"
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


def _error(fn):
    """The AWS (code, message) fn() raises.

    Raises when the call SUCCEEDS rather than returning a falsy sentinel.
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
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


#: The CSV-to-XLSX converter this notification target runs, hand-built from `zipfile` so the
#: deployment package stays free of third-party code.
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

#: The output prefix the handler writes converted objects under.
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


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Two LambdaFunctionConfigurations whose prefix AND suffix both overlap for one event type are
    rejected InvalidArgument with S3's exact ambiguous-configuration message, and the rejected put
    leaves the prior configuration untouched; the same pair with disjoint prefixes is accepted.
    """
    s3, lam = ctx.client("s3"), ctx.client("lambda")
    bucket = _create_bucket(ctx, "etl")
    pipe = _pipeline(ctx, bucket)
    lam.add_permission(FunctionName=pipe["name"], StatementId="s3invoke",
                       Action="lambda:InvokeFunction", Principal="s3.amazonaws.com",
                       SourceArn=f"arn:aws:s3:::{bucket}")

    def entry(name, prefix):
        return {"Id": name, "LambdaFunctionArn": pipe["arn"], "Events": ["s3:ObjectCreated:*"],
                "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": prefix},
                                                   {"Name": "suffix", "Value": ".csv"}]}}}

    # Establish the propagation window with a single-entry put first, so the rejection below cannot
    # be the eventually-consistent destination validation wearing a different hat.
    _ok, tries = _retry_client_error(
        lambda: s3.put_bucket_notification_configuration(
            Bucket=bucket,
            NotificationConfiguration={"LambdaFunctionConfigurations": [entry("solo", "raw/")]}),
        codes=("InvalidArgument",), timeout_s=180.0,
        description="the single-entry configuration was accepted")
    print(f"  [validation] single entry accepted on try {tries}", flush=True)

    code, message = _error(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={
            "LambdaFunctionConfigurations": [entry("a", "raw/"), entry("b", "raw/")]}))
    assert code == "InvalidArgument", (
        f"two LambdaFunctionConfigurations whose prefix AND suffix overlap for the same event type "
        f"must be rejected InvalidArgument, got {code!r} — an object under raw/ ending .csv would "
        f"match both, and S3 refuses the ambiguity rather than choosing"
    )
    expected_message = (
        "Configuration is ambiguously defined. Cannot have overlapping suffixes in two rules if "
        "the prefixes are overlapping for the same event type."
    )
    assert message == expected_message, (
        f"S3 answers every notification-validation failure with the same InvalidArgument code, so "
        f"the message is what pins this refusal to the overlap; expected {expected_message!r}, got "
        f"{message!r}"
    )

    # The effect is absent: the rejected put did not replace the configuration that was there.
    still = s3.get_bucket_notification_configuration(Bucket=bucket)["LambdaFunctionConfigurations"]
    assert len(still) == 1 and still[0]["Id"] == "solo", (
        f"a rejected put must leave the previous configuration intact; the bucket reports {still!r}"
    )

    # Positive control: the same two entries with DISJOINT prefixes are accepted, so the conflict is
    # the overlap and not the fact of having two entries.
    both, _t = _retry_client_error(
        lambda: s3.put_bucket_notification_configuration(
            Bucket=bucket, NotificationConfiguration={
                "LambdaFunctionConfigurations": [entry("a", "raw/"), entry("b", "staging/")]}),
        codes=("InvalidArgument",), timeout_s=180.0,
        description="the disjoint two-entry configuration was accepted")
    stored = s3.get_bucket_notification_configuration(Bucket=bucket)["LambdaFunctionConfigurations"]
    assert sorted(e["Id"] for e in stored) == ["a", "b"], (
        f"the disjoint pair must both be stored, under the Ids that were sent; the bucket reports "
        f"{stored!r}"
    )
    prefixes = sorted(r["Value"] for e in stored
                      for r in e["Filter"]["Key"]["FilterRules"] if r["Name"] == "Prefix")
    assert prefixes == ["raw/", "staging/"], (
        f"the stored prefixes read {prefixes!r}, expected the disjoint pair that was sent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
