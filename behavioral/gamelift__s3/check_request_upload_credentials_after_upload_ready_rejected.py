"""request-upload-credentials-after-upload-ready-rejected."""
from __future__ import annotations

import io
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-upload-credentials-after-upload-ready-rejected"
GROUP = "builds"
SERVICES = ["gamelift", "s3"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _server_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bin/server.sh", "#!/bin/sh\necho match server\n")
        zf.writestr("maps/arena.txt", "arena-north\narena-south\n")
    return buf.getvalue()


def _refused(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected GameLift to refuse new upload credentials, got {result!r}")


def _until_not_initialized(gl, build_id: str, ctx) -> dict:
    """DescribeBuild polled until the build leaves INITIALIZED, bounded by the check's budget."""
    left = ctx.time_left()
    cap = 240.0 if left is None else max(5.0, min(240.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        build = gl.describe_build(BuildId=build_id)["Build"]
        if build["Status"] != "INITIALIZED":
            return build
        assert time.monotonic() < deadline, f"build still INITIALIZED after {cap:.0f}s"
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Bytes put to a build's upload location take it to READY with SizeOnDisk equal to the zip's
    length; once READY, RequestUploadCredentials is refused and the build's Status and SizeOnDisk
    stay unchanged.

    Reference: https://docs.aws.amazon.com/gameliftservers/latest/developerguide/gamelift-build-cli-uploading-builds.html
    """
    gl = ctx.client("gamelift")
    name = ctx.unique_name("sim2real-xsvc-glr-")
    out = gl.create_build(Name=name, Version="2.0", OperatingSystem="AMAZON_LINUX_2023",
                          ServerSdkVersion="5.2.0", Tags=[{"Key": "sim2real", "Value": name}])
    build_id = out["Build"]["BuildId"]
    ctx.on_cleanup(_teardown(lambda: gl.delete_build(BuildId=build_id), "NotFoundException"))
    assert re.fullmatch(r"build-[0-9a-f-]{36}", build_id), f"build id has shape {build_id!r}"
    assert out["Build"]["Status"] == "INITIALIZED", f"new build is {out['Build']['Status']!r}"

    # Positive control: while INITIALIZED, fresh credentials are issued for the same location.
    fresh = gl.request_upload_credentials(BuildId=build_id)
    same = (fresh["StorageLocation"]["Bucket"], fresh["StorageLocation"]["Key"])
    minted = (out["StorageLocation"]["Bucket"], out["StorageLocation"]["Key"])
    assert same == minted, f"fresh credentials target {same!r}, CreateBuild named {minted!r}"

    creds = fresh["UploadCredentials"]
    s3 = ctx.client("s3", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    body = _server_zip()
    s3.put_object(Bucket=same[0], Key=same[1], Body=body)

    build = _until_not_initialized(gl, build_id, ctx)
    seen = (build["Status"], build["SizeOnDisk"])
    assert seen == ("READY", len(body)), (
        f"after the upload the build reads {seen!r}, expected ('READY', {len(body)})"
    )

    got = _refused(lambda: gl.request_upload_credentials(BuildId=build_id))
    want = ("InvalidRequestException", f"Cannot replace binary for {build_id} since it is "
            "already in READY status.  Please create a new Build.")
    assert got == want, f"credentials for a READY build: expected {want!r}, got {got!r}"

    after = gl.describe_build(BuildId=build_id)["Build"]
    kept = (after["Status"], after["SizeOnDisk"])
    assert kept == seen, f"the refused request moved the build from {seen!r} to {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
