"""tag-calls-on-deleted-application-not-found."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-calls-on-deleted-application-not-found"
GROUP = "tagging"
SERVICES = ["gameliftstreams", "s3"]

_REQUEST_ID_SUFFIX = re.compile(r"\s*\(Internal ID: [^)]*\)$")
_SETTLING = ("INITIALIZED", "PROCESSING")
_APP_ID = re.compile(r"[a-zA-Z0-9-]{1,32}")


def _assert_identity(ctx, made) -> None:
    """The new Id follows the model pattern; the Arn names it in this Region and account."""
    app_id, arn = made.get("Id", ""), made.get("Arn", "")
    assert _APP_ID.fullmatch(app_id), f"CreateApplication returned Id {app_id!r}"
    want = (
        rf"arn:aws[a-z-]*:gameliftstreams:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":application/{re.escape(app_id)}"
    )
    assert re.fullmatch(want, arn), f"CreateApplication returned Arn {arn!r} for Id {app_id!r}"


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _refused(fn):
    """``(code, message)`` of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        text = err.get("Message") or err.get("message") or ""
        return err["Code"], _REQUEST_ID_SUFFIX.sub("", text)
    raise AssertionError(f"a tag call on a deleted application succeeded: {answer!r}")


def _status(gls, app_id: str):
    """The application's Status, or None once GetApplication reports it gone."""
    try:
        return gls.get_application(Identifier=app_id)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _until(ctx, read, done, what: str, wanted: float = 600.0):
    deadline = time.monotonic() + _cap(ctx, wanted)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {value!r}")
        time.sleep(2)


def _drop_application(ctx, gls, app_id: str) -> None:
    status = _until(ctx, lambda: _status(gls, app_id), lambda s: s not in _SETTLING,
                    "application never left processing")
    if status not in (None, "DELETING"):
        try:
            gls.delete_application(Identifier=app_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _until(ctx, lambda: _status(gls, app_id), lambda s: s is None, "application never went away")


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once an application is deleted, TagResource, UntagResource and ListTagsForResource on its
    ARN answer NotFoundException, though UntagResource removed a key while it existed.

    Reference: https://docs.aws.amazon.com/gameliftstreams/latest/apireference/API_UntagResource.html
    """
    s3 = ctx.client("s3")
    gls = ctx.client("gameliftstreams")

    bucket = ctx.unique_name("sim2real-gls-tagdel-").lower()
    bucket_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        bucket_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**bucket_args)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_object(Bucket=bucket, Key="pkg/start.sh", Body=b"#!/bin/sh\necho started\n")

    made = gls.create_application(
        Description=ctx.unique_name("sim2real-tagdel-"),
        RuntimeEnvironment={"Type": "UBUNTU", "Version": "22_04_LTS"},
        ExecutablePath="start.sh",
        ApplicationSourceUri=f"s3://{bucket}/pkg/",
        Tags={"sim2real": CHECK, "tier": "bronze"},
    )
    app_id, arn = made["Id"], made["Arn"]
    ctx.on_cleanup(lambda i=app_id: _drop_application(ctx, gls, i))
    _assert_identity(ctx, made)

    settled = _until(ctx, lambda: _status(gls, app_id), lambda s: s not in _SETTLING,
                     "application never left processing")
    assert settled == "READY", f"application settled {settled!r}, not READY"

    gls.untag_resource(ResourceArn=arn, TagKeys=["tier"])
    live = _until(ctx, lambda: gls.list_tags_for_resource(ResourceArn=arn).get("Tags", {}),
                  lambda t: "tier" not in t, "UntagResource never removed the key", 60.0)
    assert live == {"sim2real": CHECK}, f"tags after UntagResource were {live!r}"

    gls.delete_application(Identifier=app_id)
    _until(ctx, lambda: _status(gls, app_id), lambda s: s is None,
           "GetApplication still finds the deleted application")

    # The tagging calls answer their own not-found shape, unlike GetApplication's.
    gone = ("NotFoundException", "Resource was not found")
    for label, call in (
        ("UntagResource", lambda: gls.untag_resource(ResourceArn=arn, TagKeys=["sim2real"])),
        ("TagResource", lambda: gls.tag_resource(ResourceArn=arn, Tags={"tier": "silver"})),
        ("ListTagsForResource", lambda: gls.list_tags_for_resource(ResourceArn=arn)),
    ):
        got = _refused(call)
        assert got == gone, f"{label} on the deleted application answered {got!r}, not {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
