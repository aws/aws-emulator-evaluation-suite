"""build-upload-to-minted-location-lands-encrypted-and-readies-build."""
from __future__ import annotations

import io
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "build-upload-to-minted-location-lands-encrypted-and-readies-build"
GROUP = "storage"
SERVICES = ["gamelift", "s3"]

BUILD_ID = re.compile(r"^build-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, want_s: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(5.0, min(want_s, left - 60.0))


def _archive() -> bytes:
    """A small build archive holding one launch script and one data file."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bin/launch.sh", "#!/bin/sh\necho launching\n")
        zf.writestr("data/levels.txt", "arena\ncanyon\n" * 64)
    return buf.getvalue()


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """S3 accepts build files uploaded with CreateBuild's temporary credentials to the returned
    location with AES256 server-side encryption, refuses those credentials a read of it, and the
    build then reaches READY reporting the uploaded size.

    Reference: https://docs.aws.amazon.com/gameliftservers/latest/developerguide/gamelift-build-cli-uploading-create-build.html
    Reference: https://docs.aws.amazon.com/gameliftservers/latest/developerguide/security-data-protection.html
    """
    gl = ctx.client("gamelift")
    created = gl.create_build(
        Name=ctx.unique_name("sim2real-xsvc-build"), Version="1.0.0",
        OperatingSystem="AMAZON_LINUX_2023", ServerSdkVersion="5.1.0",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    build_id = created["Build"]["BuildId"]
    ctx.on_cleanup(_teardown(lambda: gl.delete_build(BuildId=build_id), "NotFoundException"))
    assert BUILD_ID.match(build_id), (
        f"CreateBuild returns a build- id; got one of length {len(build_id)}")
    assert created["Build"]["Status"] == "INITIALIZED", (
        f"a build created without files starts INITIALIZED; got {created['Build']['Status']!r}")

    location = created["StorageLocation"]
    assert all(isinstance(location.get(k), str) and location[k] for k in ("Bucket", "Key")), (
        f"CreateBuild returns a storage location with a bucket and key; got keys "
        f"{sorted(location)!r}")
    minted = created["UploadCredentials"]
    s3_creds = {
        "aws_access_key_id": minted["AccessKeyId"],
        "aws_secret_access_key": minted["SecretAccessKey"],
        "aws_session_token": minted["SessionToken"],
    }
    s3 = ctx.client("s3", creds=s3_creds)
    body = _archive()
    put = s3.put_object(Bucket=location["Bucket"], Key=location["Key"], Body=body)
    assert put.get("ServerSideEncryption") == "AES256", (
        f"the build location stores uploads server-side encrypted; PutObject answered "
        f"ServerSideEncryption {put.get('ServerSideEncryption')!r}")
    principal = ctx.client("sts", creds=s3_creds).get_caller_identity()["Arn"]
    partition = principal.split(":")[1]
    try:
        read = s3.get_object(Bucket=location["Bucket"], Key=location["Key"])
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"the upload credentials must not read the location; got {read!r}")
    want = ("AccessDenied",
            f"User: {principal} is not authorized to perform: s3:GetObject on resource: "
            f"\"arn:{partition}:s3:::{location['Bucket']}/{location['Key']}\" because no "
            f"session policy allows the s3:GetObject action")
    assert got == want, f"reading the uploaded build: expected {want!r}, got {got!r}"

    end = _deadline(ctx, 240.0)
    while True:
        build = gl.describe_build(BuildId=build_id)["Build"]
        if build["Status"] == "READY":
            break
        assert build["Status"] == "INITIALIZED", (
            f"an uploaded build moves from INITIALIZED to READY; it read {build['Status']!r}")
        assert time.monotonic() < end, "the uploaded build never reached READY"
        time.sleep(2)
    assert build["SizeOnDisk"] == len(body), (
        f"a READY build reports the {len(body)} bytes uploaded to its location; got "
        f"SizeOnDisk {build['SizeOnDisk']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
