"""upload-presigned-put-content-reads-back-through-upload-url."""
from __future__ import annotations

import hashlib
import io
import re
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-presigned-put-content-reads-back-through-upload-url"
GROUP = "upload"
SERVICES = ["devicefarm"]

_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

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


def _http(ctx, method: str, url: str, body: bytes | None = None) -> tuple[int, bytes]:
    headers = {"Content-Type": "application/octet-stream"} if body is not None else {}
    req = urllib.request.Request(ctx.endpoint_url(url), data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _succeeded_upload(df, arn: str, budget_s: float) -> dict:
    """GetUpload's view once processing reports SUCCEEDED; raises at the deadline otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        upload = df.get_upload(arn=arn)["upload"]
        if upload["status"] == "SUCCEEDED":
            return upload
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the uploaded archive was {upload['status']!r} after {budget_s:.0f}s, expected "
                f"SUCCEEDED (message={upload.get('message')!r})"
            )
        time.sleep(2)


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """CreateUpload returns the upload's ARN and a presigned URL that accepts a PUT; once processed,
    GetUpload's URL serves back exactly the bytes that were PUT, and a deleted upload is not found.
    """
    df = ctx.client("devicefarm")
    project_arn = df.create_project(name=ctx.unique_name("sim2real-df-upl-proj-"))["project"]["arn"]
    ctx.on_cleanup(_teardown(lambda: df.delete_project(arn=project_arn), "NotFoundException"))
    scope = rf"devicefarm:{re.escape(ctx.region)}:{ctx.account}"
    project = re.fullmatch(rf"arn:(aws[a-z-]*):{scope}:project:({_ID})", project_arn)
    assert project, f"CreateProject returned an ARN of an unexpected form ({len(project_arn)} chars)"
    partition, project_id = project.groups()

    file_name = ctx.unique_name("sim2real-df-upl-") + ".zip"
    created = df.create_upload(projectArn=project_arn, name=file_name, type="EXTERNAL_DATA")["upload"]
    upload_arn = created["arn"]
    ctx.on_cleanup(_teardown(lambda: df.delete_upload(arn=upload_arn), "NotFoundException"))
    assert re.fullmatch(rf"arn:{partition}:{scope}:upload:{re.escape(project_id)}/{_ID}", upload_arn), (
        f"CreateUpload returned an ARN of an unexpected form ({len(upload_arn)} chars), "
        "expected the project's id followed by the upload's own"
    )
    assert created["url"].startswith("https://"), (
        f"CreateUpload returned no https presigned URL: {created.get('url', '')[:40]!r}"
    )
    assert (created["name"], created["type"], created["status"]) == (
        file_name, "EXTERNAL_DATA", "INITIALIZED"), (
        f"CreateUpload echoed name/type/status {created['name']!r}, {created['type']!r}, "
        f"{created['status']!r}"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("payload/readme.txt", f"content written for {file_name}\n")
    body = buf.getvalue()
    status, text = _http(ctx, "PUT", created["url"], body)
    assert status == 200, f"PUT to the presigned URL returned {status}: {text[:200]!r}"

    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    final = _succeeded_upload(df, upload_arn, budget)
    assert final["arn"] == upload_arn, "GetUpload returned a different ARN than CreateUpload"

    status, served = _http(ctx, "GET", final["url"])
    assert status == 200, f"GET of the processed upload's URL returned {status}: {served[:200]!r}"
    assert hashlib.sha256(served).hexdigest() == hashlib.sha256(body).hexdigest(), (
        f"the processed upload served {len(served)} bytes that differ from the {len(body)} bytes PUT"
    )

    listed = [u["arn"] for page in df.get_paginator("list_uploads").paginate(arn=project_arn)
              for u in page["uploads"]]
    assert upload_arn in listed, f"ListUploads on the project did not include the upload: {len(listed)} found"

    df.delete_upload(arn=upload_arn)
    got = _error(lambda: df.get_upload(arn=upload_arn))
    assert got == ("NotFoundException", f"No upload found for arn {upload_arn}"), (
        f"GetUpload of the deleted upload returned {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
