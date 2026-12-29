"""list-applications-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-applications-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["gameliftstreams", "s3"]

# Well-formed base64 that no ListApplications response ever carried.
_UNISSUED = "c2ltMnJlYWwtYXBwcy1jdXJzb3Itbm90LWlzc3VlZA=="
_REFUSAL = (
    "ValidationException",
    "'NextToken' pagination value does not match a previously returned value"
    " from the same operation",
)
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


def _rejection(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an accepted call raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], _REQUEST_ID_SUFFIX.sub("", err.get("Message", ""))
    raise AssertionError(f"ListApplications accepted a token it never issued: {answer!r}")


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _remove_application(ctx, gls, app_id: str) -> None:
    """Delete once processing settles, then wait until GetApplication reports it gone."""
    budget = _cap(ctx, 600.0)
    deadline = time.monotonic() + budget
    while True:
        try:
            status = gls.get_application(Identifier=app_id)["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in _SETTLING or time.monotonic() > deadline:
            break
        time.sleep(2)
    if status != "DELETING":
        try:
            gls.delete_application(Identifier=app_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
    while True:
        try:
            gls.get_application(Identifier=app_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"application still present after a {budget:.0f}s teardown")
        time.sleep(2)


def _remove_bucket(s3, bucket: str) -> None:
    try:
        for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _walk(gls, page_size: int):
    """Every page of ListApplications at ``page_size``, following only tokens it returned."""
    pages, token = [], None
    while True:
        kwargs = {"MaxResults": page_size}
        if token:
            kwargs["NextToken"] = token
        page = gls.list_applications(**kwargs)
        pages.append(page)
        token = page.get("NextToken")
        if not token:
            return pages


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListApplications refuses a NextToken it never issued with a ValidationException, while the
    tokens it does issue page one application at a time through both applications just created.

    Reference: https://docs.aws.amazon.com/gameliftstreams/latest/apireference/API_ListApplications.html
    """
    s3 = ctx.client("s3")
    gls = ctx.client("gameliftstreams")

    bucket = ctx.unique_name("sim2real-gls-tok-").lower()
    bucket_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        bucket_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**bucket_args)
    ctx.on_cleanup(lambda b=bucket: _remove_bucket(s3, b))
    s3.put_object(Bucket=bucket, Key="content/launch.sh", Body=b"#!/bin/sh\necho ready\n")

    own = []
    for label in ("first", "second"):
        made = gls.create_application(
            Description=ctx.unique_name(f"sim2real-tok-{label}-"),
            RuntimeEnvironment={"Type": "UBUNTU", "Version": "22_04_LTS"},
            ExecutablePath="launch.sh",
            ApplicationSourceUri=f"s3://{bucket}/content/",
            Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(lambda i=made["Id"]: _remove_application(ctx, gls, i))
        _assert_identity(ctx, made)
        own.append(made["Id"])

    assert own[0] != own[1], f"both CreateApplication calls returned Id {own[0]!r}"

    # A list read after a create converges; walk until both new applications appear.
    deadline = time.monotonic() + _cap(ctx, 120.0)
    while True:
        seen = {item["Id"] for page in _walk(gls, 100) for item in page["Items"]}
        if all(i in seen for i in own) or time.monotonic() > deadline:
            break
        time.sleep(2)
    pages = _walk(gls, 1)
    listed = [item["Id"] for page in pages for item in page["Items"]]
    oversized = [len(p["Items"]) for p in pages if len(p["Items"]) > 1]
    assert not oversized, f"MaxResults=1 pages held {oversized!r} items"
    for app_id in own:
        assert listed.count(app_id) == 1, (
            f"a new application appeared {listed.count(app_id)} times across the pages"
        )
    assert len(pages) >= 2 and "NextToken" in pages[0], (
        f"two or more applications fit on {len(pages)} one-item page(s)"
    )

    got = _rejection(lambda: gls.list_applications(MaxResults=1, NextToken=_UNISSUED))
    assert got == _REFUSAL, f"an unissued NextToken was answered {got!r}, expected {_REFUSAL!r}"

    issued = gls.list_applications(MaxResults=1)
    assert "NextToken" in issued, f"the first one-item page carried no NextToken: {issued!r}"
    follow = gls.list_applications(MaxResults=1, NextToken=issued["NextToken"])
    assert len(follow["Items"]) == 1, (
        f"the identical request with an issued token returned {len(follow['Items'])} items"
    )
    assert follow["Items"][0]["Id"] != issued["Items"][0]["Id"], (
        "the issued token's page repeated the first page's application"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
