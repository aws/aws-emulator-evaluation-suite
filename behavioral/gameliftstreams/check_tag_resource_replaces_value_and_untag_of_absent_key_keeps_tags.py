"""tag-resource-replaces-value-and-untag-of-absent-key-keeps-tags."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-replaces-value-and-untag-of-absent-key-keeps-tags"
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


def _tag_map(gls, arn):
    return gls.list_tags_for_resource(ResourceArn=arn).get("Tags", {})


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource with a key the application already carries replaces only that key's value, and
    UntagResource naming a key the application does not carry succeeds and leaves every tag as it was.
    """
    gls = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-glsretag-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_object(Bucket=bucket, Key="pkg/run.sh", Body=b"#!/bin/sh\nexit 0\n")

    made = gls.create_application(
        Description=ctx.unique_name("sim2real-glsretag-app-")[:80],
        RuntimeEnvironment={"Type": "UBUNTU", "Version": "22_04_LTS"},
        ExecutablePath="run.sh",
        ApplicationSourceUri=f"s3://{bucket}/pkg/",
        Tags={"sim2real": CHECK, "tier": "bronze", "owner": "team-a"},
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

    start = {"sim2real": CHECK, "tier": "bronze", "owner": "team-a"}
    _wait_for(lambda: _tag_map(gls, arn), lambda t: t == start, "the tags given at create", _cap(ctx, 120.0))

    gls.tag_resource(ResourceArn=arn, Tags={"tier": "gold"})
    replaced = {"sim2real": CHECK, "tier": "gold", "owner": "team-a"}
    got = _wait_for(
        lambda: _tag_map(gls, arn),
        lambda t: t.get("tier") != "bronze",
        "the replaced tier value",
        _cap(ctx, 120.0),
    )
    assert got == replaced, f"after retagging 'tier' the application carries {got!r}, expected {replaced!r}"

    gls.untag_resource(ResourceArn=arn, TagKeys=["never-set"])
    kept = _tag_map(gls, arn)
    assert kept == replaced, f"removing an absent key changed the tags to {kept!r}, expected {replaced!r}"

    gls.untag_resource(ResourceArn=arn, TagKeys=["owner", "never-set"])
    trimmed = {"sim2real": CHECK, "tier": "gold"}
    left = _wait_for(
        lambda: _tag_map(gls, arn),
        lambda t: "owner" not in t,
        "the removal of 'owner'",
        _cap(ctx, 120.0),
    )
    assert left == trimmed, f"removing 'owner' with an absent key beside it left {left!r}, expected {trimmed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
