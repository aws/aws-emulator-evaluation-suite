"""upload-credentials-refused-beyond-their-own-build-key."""
from __future__ import annotations

import io
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-credentials-refused-beyond-their-own-build-key"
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


def _package(label: str, filler: int) -> bytes:
    """A zip whose length differs per build, so each build's SizeOnDisk names its own bytes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("launch.sh", f"#!/bin/sh\necho {label}\n")
        zf.writestr("assets/pad.txt", "x" * filler)
    return buf.getvalue()


def _refused(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected S3 to refuse the call, but it succeeded: {result!r}")


def _as_uploader(ctx, service: str, creds: dict):
    return ctx.client(service, creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _settle(gl, build_id: str, ctx) -> dict:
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
    """Upload credentials minted for one build write only that build's key: S3 refuses them a
    write to another build's key, a listing and a delete, while each build's own upload lands.

    Reference: https://docs.aws.amazon.com/gameliftservers/latest/developerguide/data-protection.html
    """
    gl = ctx.client("gamelift")
    builds = {}
    for label in ("first", "second"):
        name = ctx.unique_name(f"sim2real-xsvc-glu-{label}-")
        out = gl.create_build(Name=name, Version="1.0", OperatingSystem="AMAZON_LINUX_2023",
                              ServerSdkVersion="5.2.0", Tags=[{"Key": "sim2real", "Value": name}])
        build_id = out["Build"]["BuildId"]
        ctx.on_cleanup(_teardown(lambda b=build_id: gl.delete_build(BuildId=b), "NotFoundException"))
        assert re.fullmatch(r"build-[0-9a-f-]{36}", build_id), f"build id has shape {build_id!r}"
        builds[label] = {"id": build_id, "loc": out["StorageLocation"],
                         "creds": out["UploadCredentials"]}

    first, second = builds["first"], builds["second"]
    bucket = first["loc"]["Bucket"]
    assert second["loc"]["Bucket"] == bucket, "the two builds were given different upload buckets"
    assert first["loc"]["Key"] != second["loc"]["Key"], "the two builds were given one upload key"

    s3_first = _as_uploader(ctx, "s3", first["creds"])
    uploader = _as_uploader(ctx, "sts", first["creds"]).get_caller_identity()["Arn"]
    first_zip, second_zip = _package("first", 64), _package("second", 512)

    # The first build's credentials aimed at the second build's key.
    got = _refused(lambda: s3_first.put_object(Bucket=bucket, Key=second["loc"]["Key"],
                                               Body=first_zip))
    target = f"arn:aws:s3:::{bucket}/{second['loc']['Key']}"
    want = ("AccessDenied", f"User: {uploader} is not authorized to perform: s3:PutObject on "
            f"resource: \"{target}\" because no session policy allows the s3:PutObject action")
    assert got == want, f"write to another build's key: expected {want!r}, got {got!r}"

    got = _refused(lambda: s3_first.list_objects_v2(Bucket=bucket, Prefix=first["loc"]["Key"]))
    want = ("AccessDenied", f"User: {uploader} is not authorized to perform: s3:ListBucket on "
            f"resource: \"arn:aws:s3:::{bucket}\" with an explicit deny in a session policy")
    assert got == want, f"listing the upload bucket: expected {want!r}, got {got!r}"

    # Positive control: each build's own credentials write its own key.
    s3_first.put_object(Bucket=bucket, Key=first["loc"]["Key"], Body=first_zip)
    _as_uploader(ctx, "s3", second["creds"]).put_object(
        Bucket=bucket, Key=second["loc"]["Key"], Body=second_zip)

    own = f"arn:aws:s3:::{bucket}/{first['loc']['Key']}"
    got = _refused(lambda: s3_first.delete_object(Bucket=bucket, Key=first["loc"]["Key"]))
    want = ("AccessDenied", f"User: {uploader} is not authorized to perform: s3:DeleteObject on "
            f"resource: \"{own}\" because no session policy allows the s3:DeleteObject action")
    assert got == want, f"deleting the build's own upload: expected {want!r}, got {got!r}"

    for label, body in (("first", first_zip), ("second", second_zip)):
        build = _settle(gl, builds[label]["id"], ctx)
        seen = (build["Status"], build["SizeOnDisk"])
        assert seen == ("READY", len(body)), (
            f"{label} build reads {seen!r}; its own upload was {len(body)} bytes and should be READY"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
