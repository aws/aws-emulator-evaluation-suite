"""unsupported-notification-event-name-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile


from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "unsupported-notification-event-name-rejected"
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


def _err(fn):
    """The AWS (error code, message) fn() raises; a call that SUCCEEDS raises instead."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _retry_client_error(fn, *, codes, timeout_s=120.0, interval_s=5.0, description="call"):
    """Call fn() until it stops raising one of *codes*, within a bounded deadline: a fresh role is
    not immediately assumable by Lambda, and a fresh Lambda resource policy is not immediately
    visible to S3's destination validator."""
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


#: Error codes meaning the target is already gone: a teardown that finds nothing to do succeeded.
_ABSENT_CODES = ("NotFound", "NoSuchEntity", "NoSuchBucket", "ResourceNotFoundException")


def _swallow(fn, what):
    """Run a teardown step; an already-gone target is fine, any other failure raises."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if any(code.endswith(a) or code == a for a in _ABSENT_CODES):
            return
        raise RuntimeError(f"{what}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc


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
            raise RuntimeError(f"enumerate policies on {name}: {exc}") from exc
        return
    for pol in attached:
        _swallow(lambda p=pol: iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"]),
                 f"detach {pol['PolicyArn']} from {name}")
    for pol_name in inline:
        _swallow(lambda n=pol_name: iam.delete_role_policy(RoleName=name, PolicyName=n),
                 f"delete inline {pol_name} on {name}")
    _swallow(lambda: iam.delete_role(RoleName=name), f"delete role {name}")


def _zip_source(source):
    """The Lambda deployment package, built in process (no S3 asset or layer)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", source)
    return buf.getvalue()


def _create_function(ctx, name, role_arn, source, *, env=None, vpc=None, timeout=30):
    """create_function with its teardown, retrying InvalidParameterValueException while a fresh
    role is not yet assumable by Lambda."""
    lam = ctx.client("lambda")
    kwargs = dict(FunctionName=name, Runtime="python3.12", Role=role_arn,
                  Handler="lambda_function.handler", Timeout=timeout,
                  Code={"ZipFile": _zip_source(source)}, Tags={"sim2real": "streaming-and-iot"})
    if env is not None:
        kwargs["Environment"] = {"Variables": env}
    if vpc is not None:
        kwargs["VpcConfig"] = vpc
    # Registered FIRST so LIFO reaps the log group after the function is gone: a buffered stream
    # can be flushed after the delete and recreate it, and delete_function never removes it.
    ctx.on_cleanup(lambda: _reap_log_group(ctx, f"/aws/lambda/{name}"))
    ctx.on_cleanup(lambda: _swallow(lambda: lam.delete_function(FunctionName=name),
                                    f"delete function {name}"))
    created, _tries = _retry_client_error(
        lambda: lam.create_function(**kwargs),
        codes=("InvalidParameterValueException",), timeout_s=180.0,
        description=f"create_function {name} (role assumable by Lambda)")
    return created


def _reap_log_group(ctx, name, rounds=3, window_s=12.0):
    """Delete a Lambda log group until it stays gone; True once a window passes with no reappearance.
    Bounded, so a group that keeps reappearing reports a leak instead of hanging."""
    logs = ctx.client("logs")
    for _ in range(rounds):
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise RuntimeError(f"delete_log_group {name}: {exc}") from exc
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"delete_log_group {name}: {exc}") from exc
        deadline, back = time.monotonic() + window_s, False
        while time.monotonic() < deadline:
            groups = [g["logGroupName"] for g in logs.describe_log_groups(
                logGroupNamePrefix=name).get("logGroups") or []]
            if name in groups:
                back = True
                break
            time.sleep(4.0)
        if not back:
            return True
    raise RuntimeError(f"log group {name} kept reappearing after {rounds} deletes")


def _wait_active(ctx, name, timeout_s=300.0):
    """Poll until the function reports Active. A VPC attachment is the slow case."""
    return _poll_until(
        lambda: ctx.client("lambda").get_function_configuration(FunctionName=name)["State"],
        lambda s: s == "Active", timeout_s=timeout_s, interval_s=5.0,
        description=f"function {name} Active")


def _create_bucket(ctx, kind="bucket"):
    """A bucket with the region constraint a non-default region needs, plus its teardown."""
    s3 = ctx.client("s3")
    name = _xname(ctx, kind)
    kwargs = {"Bucket": name}
    # us-east-1 is S3's default location and rejects an explicit LocationConstraint naming
    # itself, so it is the one region that must omit it.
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
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(
            f"could not delete bucket {bucket}: {type(exc).__name__}: {exc}"
        ) from exc


#: A CSV-to-XLSX converter, inlined so the package is built in process; building the workbook with
#: `zipfile` keeps it free of third-party code.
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

#: The prefix the converter writes its output under.
_OUTPUT_PREFIX = "converted/"

#: The message S3 gives for an Events value outside its closed vocabulary.
_UNSUPPORTED_EVENT_MESSAGE = "The event is not supported for notifications"

#: The message S3 gives when the destination's resource policy does not admit s3.amazonaws.com —
#: the OTHER thing PutBucketNotificationConfiguration validates, under the same InvalidArgument
#: code.
_UNVALIDATED_DESTINATION_MESSAGE = "Unable to validate the following destination configurations"


def _pipeline(ctx, bucket):
    """The converter function and its role, with no S3 invoke permission granted yet.

    Returns {name, arn}.
    """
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


def _notification(ctx, bucket):
    """The notification configuration BODY — the response envelope's metadata is not the claim."""
    resp = ctx.client("s3").get_bucket_notification_configuration(Bucket=bucket)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An unsupported Events value is rejected on its own message regardless of whether the Lambda
    destination's invoke permission exists; a missing permission is a distinct failure with a
    distinct message under the same InvalidArgument code, so neither cause masks the other.
    """
    s3, lam = ctx.client("s3"), ctx.client("lambda")
    bucket = _create_bucket(ctx, "etl")
    pipe = _pipeline(ctx, bucket)

    def config(events):
        return {"LambdaFunctionConfigurations": [{
            "LambdaFunctionArn": pipe["arn"], "Events": events,
            "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": "raw/"},
                                               {"Name": "suffix", "Value": ".csv"}]}}}]}

    valid_cfg = config(["s3:ObjectCreated:*"])
    invalid_cfg = config(["s3:ObjectCreated:Bogus"])

    # The invoke permission does not exist yet. An unsupported event name is still refused by its
    # OWN message, not by the generic destination-validation one — the vocabulary check does not
    # need the destination to be reachable at all.
    code, message = _err(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration=invalid_cfg))
    assert (code, message) == ("InvalidArgument", _UNSUPPORTED_EVENT_MESSAGE), (
        f"an event type S3 does not publish must be refused ('InvalidArgument', "
        f"{_UNSUPPORTED_EVENT_MESSAGE!r}) even with no destination permission in place, got "
        f"{(code, message)!r}"
    )
    assert _notification(ctx, bucket) == {}, "the rejected put must not have stored anything"

    # Grant the invoke permission. The SAME invalid event name is refused with the SAME message —
    # the vocabulary check's verdict does not depend on destination-policy state either way.
    lam.add_permission(FunctionName=pipe["name"], StatementId="s3invoke",
                       Action="lambda:InvokeFunction", Principal="s3.amazonaws.com",
                       SourceArn=f"arn:aws:s3:::{bucket}")
    code2, message2 = _err(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration=invalid_cfg))
    assert (code2, message2) == ("InvalidArgument", _UNSUPPORTED_EVENT_MESSAGE), (
        f"the unsupported event name must still be refused ('InvalidArgument', "
        f"{_UNSUPPORTED_EVENT_MESSAGE!r}) once the destination is permitted, got "
        f"{(code2, message2)!r} — permission state must not change which validation fires"
    )
    assert _notification(ctx, bucket) == {}, "the rejected put must still not have stored anything"

    # Restore: the identical request with the supported wildcard event now installs.
    _ok, tries = _retry_client_error(
        lambda: s3.put_bucket_notification_configuration(
            Bucket=bucket, NotificationConfiguration=valid_cfg),
        codes=("InvalidArgument",), timeout_s=180.0,
        description="the wildcard event configuration was accepted once permitted")
    stored = _notification(ctx, bucket)
    assert stored.get("LambdaFunctionConfigurations", [{}])[0].get("Events") == [
        "s3:ObjectCreated:*"], f"the control configuration must store the wildcard event; it reads {stored!r}"

    # Break the OTHER thing: revoke the invoke permission while the event name stays valid. This
    # is refused too, under the same InvalidArgument code, but with the DESTINATION message, not
    # the event one — the two causes are distinguishable from the message alone.
    lam.remove_permission(FunctionName=pipe["name"], StatementId="s3invoke")
    code3, message3 = _err(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration=valid_cfg))
    assert (code3, message3) == ("InvalidArgument", _UNVALIDATED_DESTINATION_MESSAGE), (
        f"a supported event name naming a destination with no invoke permission must be refused "
        f"('InvalidArgument', {_UNVALIDATED_DESTINATION_MESSAGE!r}), got {(code3, message3)!r}"
    )
    assert message3 != _UNSUPPORTED_EVENT_MESSAGE, (
        "a missing destination permission must not be reported through the event-vocabulary "
        "message — the two failures are independent and must stay distinguishable"
    )
    after = _notification(ctx, bucket)
    assert after == stored, (
        f"the rejected put must leave the previously stored configuration untouched; it was "
        f"{stored!r} and is now {after!r}"
    )

    # Restore again: re-granting the permission makes the identical call succeed once more.
    lam.add_permission(FunctionName=pipe["name"], StatementId="s3invoke-2",
                       Action="lambda:InvokeFunction", Principal="s3.amazonaws.com",
                       SourceArn=f"arn:aws:s3:::{bucket}")
    _ok2, tries2 = _retry_client_error(
        lambda: s3.put_bucket_notification_configuration(
            Bucket=bucket, NotificationConfiguration=valid_cfg),
        codes=("InvalidArgument",), timeout_s=180.0,
        description="the wildcard event configuration was accepted once re-permitted")
    final = _notification(ctx, bucket)
    assert final.get("LambdaFunctionConfigurations", [{}])[0].get("Events") == [
        "s3:ObjectCreated:*"], f"the restored configuration must store the wildcard event; it reads {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
