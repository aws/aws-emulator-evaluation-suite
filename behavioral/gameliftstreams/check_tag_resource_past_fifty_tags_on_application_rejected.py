"""tag-resource-past-fifty-tags-on-application-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-past-fifty-tags-on-application-rejected"
GROUP = "tagging"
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
    """``(code, message)`` of the error ``call()`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused, but it answered {answer!r}")


def _tag_map(gls, arn):
    return gls.list_tags_for_resource(ResourceArn=arn).get("Tags", {})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An application holds at most 50 tags: TagResource adding a 51st key is refused with
    BadRequestException and changes no tag, while retagging an existing key at 50 succeeds and the
    same new key is accepted once one tag has been removed.
    """
    gls = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-glstagcap-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_object(Bucket=bucket, Key="pkg/run.sh", Body=b"#!/bin/sh\nexit 0\n")

    made = gls.create_application(
        Description=ctx.unique_name("sim2real-glstagcap-app-")[:80],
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
    # Settle processing here, under the check's budget, so the teardown only deletes.
    settled = _wait_for(
        lambda: _status_or_gone(gls, arn),
        lambda s: s in ("READY", "ERROR", "GONE"),
        "the application to finish processing",
        _cap(ctx, 900.0),
    )
    assert settled == "READY", f"the application settled in {settled!r}, expected READY"

    fill = {f"slot-{n:02d}": str(n) for n in range(49)}
    gls.tag_resource(ResourceArn=arn, Tags=fill)
    full = {"sim2real": CHECK, **fill}
    at_limit = _wait_for(lambda: _tag_map(gls, arn), lambda t: len(t) >= 50, "50 tags", _cap(ctx, 120.0))
    assert at_limit == full, f"after filling to 50 the application carries {len(at_limit)} tags, not the 50 sent"

    code, message = _refusal(lambda: gls.tag_resource(ResourceArn=arn, Tags={"extra": "x"}))
    expected = ("BadRequestException", "The resultant tag set must not have more than 50 user tags.")
    assert (code, message) == expected, f"a 51st tag was refused with {(code, message)!r}, expected {expected!r}"

    unchanged = _tag_map(gls, arn)
    assert unchanged == full, (
        f"the refused TagResource changed the tags: {sorted(set(unchanged) ^ set(full))!r} differ"
    )

    gls.tag_resource(ResourceArn=arn, Tags={"slot-00": "renamed"})
    retagged = _wait_for(
        lambda: _tag_map(gls, arn),
        lambda t: t.get("slot-00") == "renamed",
        "the retagged slot-00",
        _cap(ctx, 120.0),
    )
    assert len(retagged) == 50, f"retagging an existing key at the limit left {len(retagged)} tags, not 50"

    gls.untag_resource(ResourceArn=arn, TagKeys=["slot-48"])
    _wait_for(lambda: _tag_map(gls, arn), lambda t: "slot-48" not in t, "the removal of slot-48", _cap(ctx, 120.0))
    gls.tag_resource(ResourceArn=arn, Tags={"extra": "x"})
    final = _wait_for(lambda: _tag_map(gls, arn), lambda t: "extra" in t, "the accepted extra tag", _cap(ctx, 120.0))
    assert len(final) == 50 and final["extra"] == "x", (
        f"after freeing a slot, the new key left {len(final)} tags with extra={final.get('extra')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
