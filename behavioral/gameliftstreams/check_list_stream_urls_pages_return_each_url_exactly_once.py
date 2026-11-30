"""list-stream-urls-pages-return-each-url-exactly-once."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-stream-urls-pages-return-each-url-exactly-once"
GROUP = "pagination"
SERVICES = ["gameliftstreams"]

_URL_COUNT = 3
_PAGE_CAP = 20
_SETTLING = ("INITIALIZED", "PROCESSING", "ACTIVATING", "UPDATING_LOCATIONS")


def _undo(call, *gone):
    """Run ``call``; only the listed not-found codes count as already undone."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone:
            raise


def _settle(read, budget_s=900.0):
    """Poll ``read`` until its Status leaves the provisioning states."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got["Status"] not in _SETTLING:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"still {got['Status']!r} after {budget_s}s")
        time.sleep(2)


def _arn_prefix(ctx):
    """The ARN prefix every resource of this service carries in this Region and account."""
    return rf"arn:aws:gameliftstreams:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"


def _content_bucket(ctx, s3):
    """A bucket holding a one-line launcher that only this account's GameLift Streams may read."""
    bucket = ctx.unique_name("sim2real-urlpg-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _undo(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="app/run.sh", Body=b"#!/bin/sh\nexec sleep 600\n")
    ctx.on_cleanup(
        lambda: _undo(lambda: s3.delete_object(Bucket=bucket, Key="app/run.sh"), "NoSuchBucket")
    )
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "gameliftstreams.amazonaws.com"},
            "Action": ["s3:GetObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))
    return bucket


def _walk(gls, group_arn):
    """Every ListStreamUrls page for one stream group at one item per page."""
    pages, token = [], None
    for _ in range(_PAGE_CAP):
        kwargs = {"StreamGroupIdentifier": group_arn, "MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = gls.list_stream_urls(**kwargs)
        pages.append([item["StreamUrlId"] for item in page["Items"]])
        token = page.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"ListStreamUrls still returned a NextToken after {_PAGE_CAP} pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Following NextToken through ListStreamUrls for one stream group at MaxResults=1 returns
    each of its stream URLs on exactly one page, and the last page carries no NextToken.
    """
    gls = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")
    bucket = _content_bucket(ctx, s3)

    app = gls.create_application(
        Description=ctx.unique_name("sim2real-urlpg-app-"),
        RuntimeEnvironment={"Type": "UBUNTU", "Version": "22_04_LTS"},
        ExecutablePath="run.sh",
        ApplicationSourceUri=f"s3://{bucket}/app",
        Tags={"sim2real": CHECK},
    )
    app_arn = app["Arn"]
    assert re.fullmatch(_arn_prefix(ctx) + r"application/a-[A-Za-z0-9]+", app_arn), (
        "CreateApplication returned an Arn that is not application/a-<id> here"
    )
    ctx.on_cleanup(
        lambda: _undo(lambda: gls.delete_application(Identifier=app_arn), "ResourceNotFoundException")
    )
    ready = _settle(lambda: gls.get_application(Identifier=app_arn))
    assert ready["Status"] == "READY", (
        f"application settled at {ready['Status']!r} ({ready.get('StatusReason')!r})"
    )

    group = gls.create_stream_group(
        Description=ctx.unique_name("sim2real-urlpg-sg-"),
        StreamClass="gen6n_small",
        LocationConfigurations=[
            {"LocationName": ctx.region, "AlwaysOnCapacity": 0, "MaximumCapacity": 0}
        ],
        Tags={"sim2real": CHECK},
    )
    group_arn = group["Arn"]
    assert re.fullmatch(r"sg-[A-Za-z0-9]+", group["Id"]), "CreateStreamGroup Id is not an sg- id"
    assert re.fullmatch(_arn_prefix(ctx) + rf"streamgroup/{re.escape(group['Id'])}", group_arn), (
        "CreateStreamGroup returned an Arn that is not streamgroup/<Id> here"
    )
    ctx.on_cleanup(
        lambda: _undo(lambda: gls.delete_stream_group(Identifier=group_arn), "ResourceNotFoundException")
    )
    settled = _settle(lambda: gls.get_stream_group(Identifier=group_arn))
    assert settled["Status"] == "ACTIVE", (
        f"stream group settled at {settled['Status']!r} ({settled.get('StatusReason')!r})"
    )

    gls.associate_applications(Identifier=group_arn, ApplicationIdentifiers=[app_arn])
    ctx.on_cleanup(lambda: _undo(
        lambda: gls.disassociate_applications(Identifier=group_arn, ApplicationIdentifiers=[app_arn]),
        "ResourceNotFoundException",
    ))
    deadline = time.monotonic() + 600.0
    while True:
        states = gls.get_application(Identifier=app_arn).get("ReplicationStatuses", [])
        if any(r["Location"] == ctx.region and r["Status"] == "COMPLETED" for r in states):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"application replication never completed: {states!r}")
        time.sleep(2)

    made = []
    for n in range(_URL_COUNT):
        url = gls.create_stream_url(
            Identifier=group_arn,
            ApplicationIdentifier=app_arn,
            Protocol="WebRTC",
            UrlExpiresAfterMinutes=30,
            Locations=[ctx.region],
            Description=f"page-walk-{n}",
        )
        ctx.on_cleanup(lambda uid=url["StreamUrlId"]: _undo(
            lambda: gls.revoke_stream_url(Identifier=group_arn, StreamUrlIdentifier=uid),
            "ResourceNotFoundException",
        ))
        assert re.fullmatch(r"su-[A-Za-z0-9]+", url["StreamUrlId"]), (
            f"CreateStreamUrl StreamUrlId of length {len(url['StreamUrlId'])} is not an su- id"
        )
        url_shape = (
            _arn_prefix(ctx)
            + rf"streamurl/{re.escape(group['Id'])}/{re.escape(url['StreamUrlId'])}"
        )
        assert re.fullmatch(url_shape, url["Arn"]), (
            "CreateStreamUrl Arn is not streamurl/<group id>/<StreamUrlId> here"
        )
        made.append(url["StreamUrlId"])
    assert len(set(made)) == _URL_COUNT, f"CreateStreamUrl returned {len(set(made))} distinct ids"

    pages = _walk(gls, group_arn)
    crowded = [len(p) for p in pages if len(p) > 1]
    assert not crowded, f"MaxResults=1 pages held these item counts: {crowded!r}"
    flat = [uid for page in pages for uid in page]
    assert sorted(flat) == sorted(made), (
        f"the page walk returned {len(flat)} ids ({len(set(flat))} distinct) for the group's "
        f"{_URL_COUNT} stream URLs, {len(set(made) - set(flat))} of them missing"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
