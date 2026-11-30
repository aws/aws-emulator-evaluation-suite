"""list-stream-urls-lists-new-urls-and-follows-status."""
from __future__ import annotations

import json
import time
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-stream-urls-lists-new-urls-and-follows-status"
GROUP = "pagination"
SERVICES = ["gameliftstreams"]

# Fields a summary repeats from the CreateStreamUrl answer.
_ECHOED = ("Arn", "UsageLimit", "RemainingUses", "CreatedAt", "ExpiresAt")


def _comparable(value):
    """Timestamps at whole-second precision, which every answer carries; other values as given."""
    return int(value.timestamp()) if isinstance(value, datetime) else value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what, budget_s=900.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _urls(gls, wanted, page_size=1, **filters):
    """ListStreamUrls summaries whose Arn is in ``wanted``, across every one-item page.

    The secret StreamUrl is replaced by whether it equals the one created, so no link is printed.
    """
    rows = {}
    for page in gls.get_paginator("list_stream_urls").paginate(
        PaginationConfig={"PageSize": page_size}, **filters
    ):
        for item in page["Items"]:
            if item["Arn"] in wanted:
                shown = {k: v for k, v in item.items() if k != "StreamUrl"}
                shown["StreamUrl matches"] = item.get("StreamUrl") == wanted[item["Arn"]]
                rows.setdefault(item["Arn"], []).append(shown)
    return rows


def _issue_group_delete(gls, arn, budget_s=900.0):
    """Send DeleteStreamGroup once the group has left ACTIVATING; return when it is accepted."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            status = gls.get_stream_group(Identifier=arn)["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETING":
            return
        if status in ("ACTIVE", "ACTIVE_WITH_ERRORS", "ERROR", "EXPIRED"):
            try:
                gls.delete_stream_group(Identifier=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stream group still {status!r} after {budget_s:.0f}s; not deleted")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _group_gone(gls, arn, budget_s=1500.0):
    """Poll GetStreamGroup until it answers ResourceNotFoundException."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            gls.get_stream_group(Identifier=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"stream group still present {budget_s:.0f}s after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _build_bucket(ctx, s3):
    """A bucket with a one-file Linux build that this account's streaming service may read."""
    bucket = ctx.unique_name("sim2real-glsurl-")
    where = {} if ctx.region == "us-east-1" else {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **({"CreateBucketConfiguration": where} if where else {}))
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="pkg/play.sh", Body=b"#!/bin/sh\nsleep 30\n")
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_object(Bucket=bucket, Key="pkg/play.sh"), "NoSuchBucket")
    )
    grant = {
        "Sid": "StreamsReadsPackage",
        "Effect": "Allow",
        "Principal": {"Service": "gameliftstreams.amazonaws.com"},
        "Action": ["s3:GetObject", "s3:ListBucket"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }
    s3.put_bucket_policy(
        Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [grant]})
    )
    return bucket


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListStreamUrls lists each stream URL just created once, as CreateStreamUrl described it; its
    Status filter follows a revoke, and deleting the stream group leaves the other URL REVOKED.

    Reference: https://docs.aws.amazon.com/gameliftstreams/latest/apireference/API_ListStreamUrls.html
    Reference: https://docs.aws.amazon.com/gameliftstreams/latest/apireference/API_CreateStreamUrl.html
    """
    gls = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")
    bucket = _build_bucket(ctx, s3)

    app = gls.create_application(
        Description=ctx.unique_name("sim2real-urlapp")[:80],
        RuntimeEnvironment={"Type": "UBUNTU", "Version": "22_04_LTS"},
        ExecutablePath="play.sh",
        ApplicationSourceUri=f"s3://{bucket}/pkg",
        Tags={"sim2real": CHECK},
    )
    app_arn = app["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: gls.delete_application(Identifier=app_arn), "ResourceNotFoundException")
    )
    ready = _wait_for(
        lambda: gls.get_application(Identifier=app_arn),
        lambda r: r["Status"] in ("READY", "ERROR"),
        "a terminal application status",
    )
    assert ready["Status"] == "READY", f"application ended {ready['Status']!r}, expected READY"

    group = gls.create_stream_group(
        Description=ctx.unique_name("sim2real-urlsg")[:80],
        StreamClass="gen6n_small",
        LocationConfigurations=[{"LocationName": ctx.region, "MaximumCapacity": 12}],
        Tags={"sim2real": CHECK},
    )
    sg_arn = group["Arn"]
    ctx.on_cleanup(lambda: (_issue_group_delete(gls, sg_arn), _group_gone(gls, sg_arn)))
    active = _wait_for(
        lambda: gls.get_stream_group(Identifier=sg_arn),
        lambda r: r["Status"] not in ("ACTIVATING", "UPDATING_LOCATIONS"),
        "a settled stream group status",
    )
    assert active["Status"] == "ACTIVE", f"stream group ended {active['Status']!r}, expected ACTIVE"

    gls.associate_applications(Identifier=sg_arn, ApplicationIdentifiers=[app_arn])
    _wait_for(
        lambda: gls.get_application(Identifier=app_arn).get("ReplicationStatuses", []),
        lambda reps: any(
            r.get("Location") == ctx.region and r.get("Status") == "COMPLETED" for r in reps
        ),
        "application replication to the stream group's location",
    )

    made, lengths = {}, {"keep": 600, "drop": 900}
    for label, uses in (("keep", 3), ("drop", 2)):
        url = gls.create_stream_url(
            Identifier=sg_arn,
            ApplicationIdentifier=app_arn,
            Protocol="WebRTC",
            Locations=[ctx.region],
            UrlExpiresAfterMinutes=60,
            UsageLimit=uses,
            SessionLengthSeconds=lengths[label],
            Description=f"sim2real-{label}",
        )
        ctx.on_cleanup(
            _teardown(
                lambda u=url["Arn"]: gls.revoke_stream_url(Identifier=sg_arn, StreamUrlIdentifier=u),
                "ResourceNotFoundException",
            )
        )
        made[label] = url
    secrets = {u["Arn"]: u["StreamUrl"] for u in made.values()}
    keep, drop = made["keep"]["Arn"], made["drop"]["Arn"]

    rows = _wait_for(
        lambda: _urls(gls, secrets, StreamGroupIdentifier=sg_arn),
        lambda r: set(r) == set(secrets),
        "both new stream URLs listed under their stream group",
        budget_s=120.0,
    )
    for label, url in made.items():
        listed = rows[url["Arn"]]
        assert len(listed) == 1, f"the {label} URL is listed {len(listed)} times: {listed!r}"
        row = listed[0]
        differing = {
            k: (row.get(k), url.get(k))
            for k in _ECHOED
            if _comparable(row.get(k)) != _comparable(url.get(k))
        }
        assert not differing, (
            f"the {label} URL's summary differs from its create answer (listed, created): {differing!r}"
        )
        sent = {
            "ApplicationArn": app_arn,
            "StreamGroupArn": sg_arn,
            "Description": f"sim2real-{label}",
            "SessionLengthSeconds": lengths[label],
        }
        unlike = {k: row.get(k) for k, v in sent.items() if row.get(k) != v}
        assert not unlike, f"the {label} URL's summary differs from what was sent: {unlike!r}"
        assert row["Status"] == "ACTIVE", f"the {label} URL is listed {row['Status']!r}"
        assert row["StreamUrl matches"], f"the {label} URL's listed link differs from the created one"

    gls.revoke_stream_url(Identifier=sg_arn, StreamUrlIdentifier=drop, RevocationMode="REVOKE_URL")
    active_rows = _wait_for(
        lambda: _urls(gls, secrets, StreamGroupIdentifier=sg_arn, Status="ACTIVE"),
        lambda r: drop not in r,
        "the revoked URL leaving the ACTIVE filter",
        budget_s=120.0,
    )
    assert set(active_rows) == {keep}, f"ACTIVE filter lists {sorted(active_rows)!r} of ours"
    revoked_rows = _wait_for(
        lambda: _urls(gls, secrets, StreamGroupIdentifier=sg_arn, Status="REVOKED"),
        lambda r: drop in r,
        "the revoked URL under the REVOKED filter",
        budget_s=120.0,
    )
    assert set(revoked_rows) == {drop}, f"REVOKED filter lists {sorted(revoked_rows)!r} of ours"
    assert revoked_rows[drop][0].get("StatusReason") == "userRevoked", (
        f"the revoked URL's StatusReason is {revoked_rows[drop][0].get('StatusReason')!r}"
    )

    _issue_group_delete(gls, sg_arn)
    _group_gone(gls, sg_arn)
    after = _wait_for(
        lambda: _urls(gls, secrets, page_size=100, Status="REVOKED"),
        lambda r: keep in r,
        "the remaining URL REVOKED once its stream group is deleted",
        budget_s=600.0,
    )
    assert after[keep][0]["Status"] == "REVOKED", f"remaining URL reads {after[keep][0]!r}"
    still_active = _urls(gls, secrets, page_size=100, Status="ACTIVE")
    assert keep not in still_active, "the remaining URL is listed both ACTIVE and REVOKED"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
