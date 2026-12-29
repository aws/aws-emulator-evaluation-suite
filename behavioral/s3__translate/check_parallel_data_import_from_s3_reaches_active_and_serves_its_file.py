"""parallel-data-import-from-s3-reaches-active-and-serves-its-file."""
from __future__ import annotations

import ssl
import time
import urllib.parse
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-data-import-from-s3-reaches-active-and-serves-its-file"
GROUP = "parallel-data"
SERVICES = ["s3", "translate"]

_IMPORT_WAIT_S = 1200.0
_GONE_WAIT_S = 240.0
_ROWS = [
    ("How are you today?", "¿Qué tal estás hoy?"),
    ("The invoice is attached.", "Te adjunto la factura."),
    ("See you at the station.", "Nos vemos en la estación."),
]
_SETTLED = ("ACTIVE", "FAILED")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _csv(rows) -> bytes:
    def cell(text: str) -> str:
        return '"' + text.replace('"', '""') + '"'

    lines = [f"{cell('en')},{cell('es')}"] + [f"{cell(a)},{cell(b)}" for a, b in rows]
    return ("\n".join(lines) + "\n").encode("utf-8")


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _cap(ctx, wanted: float, margin: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - margin))


def _until_settled(ctx, translate, name: str, wait_s: float) -> dict:
    cap = _cap(ctx, wait_s, 300.0)
    deadline = time.monotonic() + cap
    while True:
        props = translate.get_parallel_data(Name=name)["ParallelDataProperties"]
        if props["Status"] in _SETTLED:
            return props
        if time.monotonic() > deadline:
            raise AssertionError(f"parallel data still {props['Status']!r} after {cap:.0f}s")
        time.sleep(2)


def _delete_parallel_data(ctx, translate, name: str) -> None:
    """Let an import finish, delete the resource, and wait until it no longer reads back."""
    try:
        _until_settled(ctx, translate, name, _IMPORT_WAIT_S)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _teardown(lambda: translate.delete_parallel_data(Name=name), "ResourceNotFoundException")()
    deadline = time.monotonic() + _cap(ctx, _GONE_WAIT_S, 30.0)
    while True:
        try:
            translate.get_parallel_data(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"parallel data still reads back {_GONE_WAIT_S:.0f}s after delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """CreateParallelData answers CREATING, imports every row of the S3 file once ACTIVE, and
    GetParallelData's presigned DataLocation downloads exactly the bytes that were imported.

    Reference: https://docs.aws.amazon.com/translate/latest/APIReference/API_GetParallelData.html
    Reference: https://docs.aws.amazon.com/translate/latest/dg/customizing-translations-parallel-data.html
    """
    s3 = ctx.client("s3")
    translate = ctx.client("translate")

    bucket = ctx.unique_name("sim2real-xsvc-trpd-").lower()
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda b=bucket: _remove_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    key = "examples/phrases.csv"
    payload = _csv(_ROWS)
    s3.put_object(Bucket=bucket, Key=key, Body=payload, ContentType="text/csv")

    name = ctx.unique_name("sim2real-xsvc-trpd-")
    config = {"S3Uri": f"s3://{bucket}/{key}", "Format": "CSV"}
    ctx.on_cleanup(lambda n=name: _delete_parallel_data(ctx, translate, n))
    created = translate.create_parallel_data(
        Name=name, ParallelDataConfig=config, ClientToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    assert (created["Name"], created["Status"]) == (name, "CREATING"), (
        f"create answered {(created.get('Name') == name, created.get('Status'))!r} "
        "(name matches, status)")

    props = _until_settled(ctx, translate, name, _IMPORT_WAIT_S)
    assert props["Status"] == "ACTIVE", f"import ended {props['Status']!r}: {props.get('Message')!r}"
    shape = (props.get("SourceLanguageCode"), props.get("TargetLanguageCodes"),
             props.get("ParallelDataConfig"))
    assert shape == ("en", ["es"], config), f"imported languages and config were {shape!r}"
    counts = (props.get("ImportedRecordCount"), props.get("FailedRecordCount"))
    assert counts == (len(_ROWS), 0), f"imported and failed record counts were {counts!r}"

    listed = []
    token = None
    while True:
        page = translate.list_parallel_data(**({"NextToken": token} if token else {}))
        listed += [p for p in page.get("ParallelDataPropertiesList", []) if p["Name"] == name]
        token = page.get("NextToken")
        if listed or not token:
            break
    assert [p["Status"] for p in listed] == ["ACTIVE"], (
        f"ListParallelData showed this resource as {[p['Status'] for p in listed]!r}")

    got = translate.get_parallel_data(Name=name)
    location = got.get("DataLocation", {})
    assert location.get("RepositoryType") == "S3", f"DataLocation was typed {location.get('RepositoryType')!r}"
    parsed = urllib.parse.urlsplit(location.get("Location") or "")
    assert (parsed.scheme, bool(parsed.netloc)) == ("https", True), (
        f"DataLocation.Location had scheme {parsed.scheme!r} and host present {bool(parsed.netloc)}")
    url = ctx.endpoint_url(location["Location"])
    with urllib.request.urlopen(url, timeout=60, context=_ssl_context(ctx.http_verify)) as resp:
        status, body = resp.status, resp.read()
    assert status == 200, f"presigned DataLocation answered {status!r}"
    assert body == payload, (
        f"presigned DataLocation served {len(body)} bytes {body[:120]!r}, "
        f"expected the {len(payload)} imported bytes")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
