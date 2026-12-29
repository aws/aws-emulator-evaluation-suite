"""create-application-from-emptied-source-prefix-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-application-from-emptied-source-prefix-rejected"
GROUP = "validation"
SERVICES = ["gameliftstreams", "s3"]

_NOPE = "ResourceNotFoundException"
_PROCESSING_WAIT_S = 600
# Application ids are an "a-" prefix and an alphanumeric suffix, at most 32 characters in all.
_APP_ID = re.compile(r"a-[A-Za-z0-9]{1,30}")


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


def _settle(read, finished, label, budget_s):
    """Re-read until ``finished`` holds; raise quoting the last read when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        latest = read()
        if finished(latest):
            return latest
        if time.monotonic() >= deadline:
            raise AssertionError(f"{label} unfinished after {budget_s:.0f}s; last read {latest!r}")
        time.sleep(2.0)


def _trim(ctx, seconds):
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 60.0))


def _wipe_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        gone = [{"Key": obj["Key"]} for obj in page.get("Contents", [])]
        if gone:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": gone})
    s3.delete_bucket(Bucket=bucket)


def _retire(gls, app_id):
    _settle(lambda: gls.get_application(Identifier=app_id)["Status"], lambda s: s in ("READY", "ERROR"),
            "application settling", 300)
    gls.delete_application(Identifier=app_id)

    def unreadable():
        try:
            gls.get_application(Identifier=app_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _NOPE:
                return True
            raise
        return False

    _settle(unreadable, bool, "application deletion", 300)


def _create_refused(ctx, gls, request):
    """Return (code, message) of a refused CreateApplication; an accepted one is cleaned up, then fails."""
    try:
        made = gls.create_application(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(_teardown(lambda: _retire(gls, made["Id"]), _NOPE))
    raise AssertionError(f"CreateApplication from an emptied prefix was accepted: {made.get('Status')!r}")


def _without_internal_id(message):
    """GameLift Streams appends ' (Internal ID: <uuid>)' to each error message."""
    text, marker, rest = message.rpartition(" (Internal ID: ")
    assert marker and rest.endswith(")"), f"no internal id suffix on {message!r}"
    return text


def _check_app_id(app_id):
    """An application id has the documented form, so a constant or empty id is caught."""
    assert isinstance(app_id, str) and _APP_ID.fullmatch(app_id), (
        f"CreateApplication returned an id of {len(str(app_id))} characters, not a-<alphanumeric>"
    )


def _described(gls, description):
    hits = []
    for page in gls.get_paginator("list_applications").paginate():
        hits.extend(item["Id"] for item in page.get("Items", []) if item.get("Description") == description)
    return hits


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After its S3 objects are deleted, a source prefix that already built a READY application is
    refused for a new one with ValidationException, while that application stays READY.

    Reference: https://docs.aws.amazon.com/gameliftstreams/latest/developerguide/applications.html
    """
    s3 = ctx.client("s3")
    gls = ctx.client("gameliftstreams")

    bucket = ctx.unique_name("sim2real-xsvc-glsempty-").lower()
    setup = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        setup["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**setup)
    ctx.on_cleanup(_teardown(lambda: _wipe_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    exe_key, exe_body = "drop/go.sh", b"#!/bin/sh\nexec sleep 60\n"
    s3.put_object(Bucket=bucket, Key=exe_key, Body=exe_body)

    def request(label):
        return {
            "Description": ctx.unique_name(f"sim2real-xsvc-glsempty-{label}-"),
            "RuntimeEnvironment": {"Type": "UBUNTU", "Version": "22_04_LTS"},
            "ExecutablePath": "go.sh",
            "ApplicationSourceUri": f"s3://{bucket}/drop/",
            "Tags": {"sim2real": CHECK},
        }

    # Positive control: the prefix with its object builds an application.
    first_id = gls.create_application(**request("first"))["Id"]
    ctx.on_cleanup(_teardown(lambda: _retire(gls, first_id), _NOPE))
    _check_app_id(first_id)
    first = _settle(lambda: gls.get_application(Identifier=first_id), lambda a: a["Status"] in ("READY", "ERROR"),
                    "first application processing", _trim(ctx, _PROCESSING_WAIT_S))
    assert first["Status"] == "READY", f"control application settled as {first['Status']!r}: {first!r}"

    # Break one thing: the prefix loses its only object.
    s3.delete_object(Bucket=bucket, Key=exe_key)
    refused_req = request("refused")
    code, message = _create_refused(ctx, gls, refused_req)
    assert (code, _without_internal_id(message)) == (
        "ValidationException",
        "No S3 objects were found at the specified source URI",
    ), f"unexpected refusal {(code, message)!r}"

    leaked = _described(gls, refused_req["Description"])
    assert leaked == [], f"the refused request left applications {len(leaked)} behind"
    kept = gls.get_application(Identifier=first_id)
    assert kept["Status"] == "READY", f"the application built before the deletion now reads {kept['Status']!r}"

    # Restore the object: the identical request is accepted and processed.
    s3.put_object(Bucket=bucket, Key=exe_key, Body=exe_body)
    again_id = gls.create_application(**refused_req)["Id"]
    ctx.on_cleanup(_teardown(lambda: _retire(gls, again_id), _NOPE))
    _check_app_id(again_id)
    assert again_id != first_id, "the restored request was given the id of the application built before it"
    again = _settle(lambda: gls.get_application(Identifier=again_id), lambda a: a["Status"] in ("READY", "ERROR"),
                    "restored application processing", _trim(ctx, _PROCESSING_WAIT_S))
    assert again["Status"] == "READY", f"the identical request after restoring settled as {again['Status']!r}"
    listed = _settle(lambda: _described(gls, refused_req["Description"]), lambda ids: again_id in ids,
                     "restored application listed", _trim(ctx, 120))
    assert listed == [again_id], f"the restored request is listed {len(listed)} times, expected once"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
