"""deleted-application-refuses-update-tagging-and-shader-cache-listing."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-application-refuses-update-tagging-and-shader-cache-listing"
GROUP = "lifecycle"
SERVICES = ["gameliftstreams"]


def _wait_for(read, done, what, budget_s):
    """Read until ``done(value)``, backing off from 2 s; raise naming ``what`` when time is up."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _cap(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _status_or_gone(gls, arn):
    try:
        return gls.get_application(Identifier=arn)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _remove_application(gls, arn):
    """Delete the application once it has finished processing, then wait until it reads absent."""
    status = _wait_for(
        lambda: _status_or_gone(gls, arn),
        lambda s: s in ("READY", "ERROR", "DELETING", "GONE"),
        "the application to finish processing before its delete",
        240.0,
    )
    if status in ("READY", "ERROR"):
        try:
            gls.delete_application(Identifier=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _wait_for(lambda: _status_or_gone(gls, arn), lambda s: s == "GONE", "the deleted application", 180.0)


def _remove_bucket(s3, bucket):
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        for obj in listed:
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(call):
    """``(code, message)`` of the error ``call()`` raises, its Internal ID suffix dropped; None while
    the call still succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        message = err.get("Message", "")
        head, sep, tail = message.rpartition(" (Internal ID: ")
        if sep and tail.endswith(")"):
            message = head
        return err["Code"], message
    assert isinstance(answer, dict), f"the call answered {answer!r}"
    return None


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once an application is deleted, UpdateApplication and ListApplicationShaderCaches on its ARN
    fail with ResourceNotFoundException naming it and TagResource and ListTagsForResource fail with
    NotFoundException, where each call succeeded while the application existed.
    """
    gls = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-glsgone-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_object(Bucket=bucket, Key="pkg/run.sh", Body=b"#!/bin/sh\nexit 0\n")

    made = gls.create_application(
        Description=ctx.unique_name("sim2real-glsgone-app-")[:80],
        RuntimeEnvironment={"Type": "UBUNTU", "Version": "22_04_LTS"},
        ExecutablePath="run.sh",
        ApplicationSourceUri=f"s3://{bucket}/pkg/",
        Tags={"sim2real": CHECK},
    )
    arn = made["Arn"]
    ctx.on_cleanup(lambda: _remove_application(gls, arn))
    arn_form = rf"arn:aws:gameliftstreams:{re.escape(ctx.region)}:{ctx.account}:application/[a-zA-Z0-9-]{{1,32}}"
    assert re.fullmatch(arn_form, arn), f"CreateApplication returned Arn {arn!r}, not an application ARN of this account"
    assert arn.rsplit("/", 1)[1] == made["Id"], f"the Arn {arn!r} does not end with the returned Id {made['Id']!r}"

    ready = _wait_for(
        lambda: _status_or_gone(gls, arn),
        lambda s: s in ("READY", "ERROR", "GONE"),
        "the application to finish processing",
        _cap(ctx, 900.0),
    )
    assert ready == "READY", f"the application settled in {ready!r}, expected READY"

    renamed = ctx.unique_name("sim2real-glsgone-upd-")[:80]
    updated = gls.update_application(Identifier=arn, Description=renamed)
    assert updated["Description"] == renamed, "UpdateApplication did not return the new description"
    gls.tag_resource(ResourceArn=arn, Tags={"stage": "live"})
    live_tags = _wait_for(
        lambda: gls.list_tags_for_resource(ResourceArn=arn).get("Tags", {}),
        lambda t: "stage" in t,
        "the stage tag on the live application",
        _cap(ctx, 120.0),
    )
    assert live_tags == {"sim2real": CHECK, "stage": "live"}, f"the live application carries {live_tags!r}"
    caches = gls.list_application_shader_caches(Identifier=arn)
    assert caches.get("Items", []) == [], f"a never-streamed application lists shader caches {caches['Items']!r}"

    gls.delete_application(Identifier=arn)
    _wait_for(lambda: _status_or_gone(gls, arn), lambda s: s == "GONE", "the deleted application", _cap(ctx, 300.0))

    attempts = {
        "UpdateApplication": lambda: gls.update_application(Identifier=arn, Description=renamed),
        "TagResource": lambda: gls.tag_resource(ResourceArn=arn, Tags={"stage": "gone"}),
        "ListTagsForResource": lambda: gls.list_tags_for_resource(ResourceArn=arn),
        "ListApplicationShaderCaches": lambda: gls.list_application_shader_caches(Identifier=arn),
    }
    got = {
        operation: _wait_for(
            lambda c=call: _refusal(c),
            lambda answer: answer is not None,
            f"{operation} to refuse the deleted application",
            _cap(ctx, 120.0),
        )
        for operation, call in attempts.items()
    }
    missing_app = ("ResourceNotFoundException", f"Resource '{arn}' does not exist")
    missing_tagged = ("NotFoundException", "Resource was not found")
    expected = {
        "UpdateApplication": missing_app,
        "TagResource": missing_tagged,
        "ListTagsForResource": missing_tagged,
        "ListApplicationShaderCaches": missing_app,
    }
    assert got == expected, f"calls on the deleted application answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
