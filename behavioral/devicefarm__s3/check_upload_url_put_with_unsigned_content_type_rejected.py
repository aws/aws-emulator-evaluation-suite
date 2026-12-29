"""upload-url-put-with-unsigned-content-type-rejected."""
from __future__ import annotations

import re
import time
import xml.etree.ElementTree as ET
from datetime import datetime
from urllib.parse import parse_qs, unquote, urlsplit

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-url-put-with-unsigned-content-type-rejected"
GROUP = "uploads"
SERVICES = ["devicefarm", "s3"]

_SIGNED_TYPE = "application/octet-stream"
_OTHER_TYPE = "text/plain"
_S3_SIGNATURE_MESSAGE = (
    "The request signature we calculated does not match the signature you provided. "
    "Check your key and signing method."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _gone(df, arn: str, attempts: int = 10) -> tuple[str, str]:
    """(code, message) GetUpload answers once the deleted upload stops reading back."""
    for attempt in range(attempts):
        try:
            answer = df.get_upload(arn=arn)["upload"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        time.sleep(min(2.0, 0.5 * 2**attempt))  # a delete may take a moment to reach reads
    raise AssertionError(f"deleted upload still reads back as {answer.get('status')!r}")


def _s3_error(resp) -> tuple[int, str, str]:
    """(status, Code, Message) of an S3 XML error answer."""
    try:
        root = ET.fromstring(resp.content)
    except ET.ParseError as exc:
        raise AssertionError(
            f"status {resp.status_code} with a body that is not XML: {resp.text[:300]!r}"
        ) from exc
    return resp.status_code, root.findtext("Code") or "", root.findtext("Message") or ""


def _presigned(url, key: str, signed_headers: str) -> dict:
    """Asserts a SigV4 presigned https URL for ``key`` signing ``signed_headers``; its query."""
    parts = urlsplit(url)
    assert parts.scheme == "https" and parts.hostname, (
        f"not an https URL with a host: scheme {parts.scheme!r}"
    )
    assert unquote(parts.path) == key, (
        "URL path is not /<project ARN>/uploads/<upload ARN>/<file name> of this upload"
    )
    query = {name: values[0] for name, values in parse_qs(parts.query).items()}
    assert query.get("X-Amz-Algorithm") == "AWS4-HMAC-SHA256", (
        f"X-Amz-Algorithm is {query.get('X-Amz-Algorithm')!r}"
    )
    assert re.fullmatch(r"[0-9a-f]{64}", query.get("X-Amz-Signature", "")), (
        "X-Amz-Signature is not 64 lowercase hex digits"
    )
    assert query.get("X-Amz-SignedHeaders") == signed_headers, (
        f"X-Amz-SignedHeaders is {query.get('X-Amz-SignedHeaders')!r}, expected {signed_headers!r}"
    )
    return query


def _until_succeeded(ctx, df, arn: str) -> dict:
    """GetUpload until the upload reads SUCCEEDED; FAILED or the deadline fails the check."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(300.0, left - 60.0))
    while True:
        upload = df.get_upload(arn=arn)["upload"]
        if upload["status"] == "SUCCEEDED":
            return upload
        if upload["status"] == "FAILED":
            raise AssertionError(f"upload processing ended FAILED: {upload.get('metadata')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"upload still {upload['status']!r} at the deadline")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """S3 refuses a PUT to a new upload's presigned URL whose Content-Type is not the one
    CreateUpload signed, leaving the upload INITIALIZED; the signed type then stores bytes
    that the SUCCEEDED upload's own URL serves back unchanged.
    """
    df = ctx.client("devicefarm")
    project_name = ctx.unique_name("sim2real-xsvc-df-ctype-")
    project_arn = df.create_project(name=project_name)["project"]["arn"]
    ctx.on_cleanup(_teardown(lambda a=project_arn: df.delete_project(arn=a), "NotFoundException"))
    project_id = project_arn.rsplit(":", 1)[-1]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:devicefarm:{re.escape(ctx.region)}:{ctx.account}:project:[0-9a-f-]{{36}}",
        project_arn,
    ), f"project ARN has an unexpected shape: {project_arn!r}"

    file_name = ctx.unique_name("sim2real-xsvc-df-data-") + ".dat"
    payload = f"external data for {file_name}\n".encode() * 8
    created = df.create_upload(projectArn=project_arn, name=file_name, type="EXTERNAL_DATA",
                               contentType=_SIGNED_TYPE)["upload"]
    upload_arn = created["arn"]
    ctx.on_cleanup(_teardown(lambda a=upload_arn: df.delete_upload(arn=a), "NotFoundException"))

    assert re.fullmatch(
        rf"arn:aws[a-z-]*:devicefarm:{re.escape(ctx.region)}:{ctx.account}:upload:"
        rf"{re.escape(project_id)}/[0-9a-f-]{{36}}",
        upload_arn,
    ), f"upload ARN is not under its project: {upload_arn!r}"
    fields = {k: created.get(k) for k in ("status", "name", "type", "contentType")}
    assert fields == {"status": "INITIALIZED", "name": file_name, "type": "EXTERNAL_DATA",
                      "contentType": _SIGNED_TYPE}, f"CreateUpload answered {fields!r}"
    assert isinstance(created.get("created"), datetime), (
        f"created is not a timestamp: {created.get('created')!r}"
    )
    put_url = created.get("url")
    assert isinstance(put_url, str), f"CreateUpload url is not a string: {type(put_url).__name__}"
    object_key = f"/{project_arn}/uploads/{upload_arn}/{file_name}"
    put_query = _presigned(put_url, object_key, "content-type;host")
    target, extra = ctx.endpoint_route(put_url)

    refused = requests.put(target, data=payload, headers={**extra, "Content-Type": _OTHER_TYPE},
                           verify=ctx.http_verify, timeout=30)
    got = _s3_error(refused)
    assert got == (403, "SignatureDoesNotMatch", _S3_SIGNATURE_MESSAGE), (
        f"PUT with Content-Type {_OTHER_TYPE} answered {got!r}"
    )
    # The refusal is synchronous, so nothing reached the upload's object.
    after_refusal = df.get_upload(arn=upload_arn)["upload"]["status"]
    assert after_refusal == "INITIALIZED", (
        f"upload read {after_refusal!r} after S3 refused the PUT, expected INITIALIZED"
    )

    stored = requests.put(target, data=payload, headers={**extra, "Content-Type": _SIGNED_TYPE},
                          verify=ctx.http_verify, timeout=30)
    assert stored.status_code == 200, (
        f"PUT with the signed Content-Type answered {stored.status_code}: {stored.text[:300]!r}"
    )

    done = _until_succeeded(ctx, df, upload_arn)
    read_url = done.get("url")
    assert isinstance(read_url, str), (
        f"SUCCEEDED upload url is not a string: {type(read_url).__name__}"
    )
    read_query = _presigned(read_url, object_key, "host")
    assert read_query["X-Amz-Signature"] != put_query["X-Amz-Signature"], (
        "SUCCEEDED upload's url carries the same signature as the PUT url"
    )
    read_target, read_extra = ctx.endpoint_route(read_url)
    served = requests.get(read_target, headers=read_extra, verify=ctx.http_verify, timeout=30)
    assert served.status_code == 200, f"GET of the upload url answered {served.status_code}"
    assert served.content == payload, (
        f"upload url served {len(served.content)} bytes that differ from the {len(payload)} stored"
    )

    df.delete_upload(arn=upload_arn)
    gone = _gone(df, upload_arn)
    assert gone == ("NotFoundException", f"No upload found for arn {upload_arn}"), (
        f"GetUpload after delete gave {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
