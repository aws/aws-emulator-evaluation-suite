"""stream-url-revoked-by-stream-group-deletion."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stream-url-revoked-by-stream-group-deletion"
GROUP = "state"
SERVICES = ["gameliftstreams"]

_GONE = "ResourceNotFoundException"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, done, what: str, budget_s: float = 900.0):
    """Poll ``read`` until ``done`` holds, within the budget and the time the runner leaves."""
    left = ctx.time_left()
    if left is not None:
        budget_s = min(budget_s, left - 30.0)
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2.0)


def _gone(fetch):
    """Read until ``fetch`` raises ResourceNotFoundException, then report True."""
    try:
        fetch()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return True
        raise
    return False


def _delete_and_wait(ctx, delete, fetch, what: str, budget_s: float = 600.0) -> None:
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise
    _wait(ctx, lambda: _gone(fetch), bool, f"{what} deletion", budget_s=budget_s)


def _urls_of_group(gls, group_arn: str) -> list:
    found, token = [], None
    while True:
        kw = {"StreamGroupIdentifier": group_arn, "MaxResults": 100}
        if token:
            kw["NextToken"] = token
        page = gls.list_stream_urls(**kw)
        found += page.get("Items", [])
        token = page.get("NextToken")
        if not token:
            return found


def _source_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-glsurl-src-").lower()[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="game/launch.sh", Body=b"#!/bin/bash\nsleep 3600\n")
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_object(Bucket=bucket, Key="game/launch.sh"), "NoSuchBucket")
    )
    read_grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "StreamsReadsContent",
                "Effect": "Allow",
                "Principal": {"Service": "gameliftstreams.amazonaws.com"},
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(read_grant))
    return bucket


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a stream group revokes every stream URL it issued: the account's URL listing
    keeps each URL, now REVOKED with reason streamGroupDeleted and its own settings intact.
    """
    gls = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")
    bucket = _source_bucket(ctx, s3)

    app_arn = gls.create_application(
        Description="sim2real-url-revocation-app",
        RuntimeEnvironment={"Type": "UBUNTU", "Version": "22_04_LTS"},
        ExecutablePath="launch.sh",
        ApplicationSourceUri=f"s3://{bucket}/game",
        Tags={"sim2real": CHECK},
    )["Arn"]
    ctx.on_cleanup(
        lambda: _delete_and_wait(
            ctx,
            lambda: gls.delete_application(Identifier=app_arn),
            lambda: gls.get_application(Identifier=app_arn),
            "application",
        )
    )
    app = _wait(
        ctx,
        lambda: gls.get_application(Identifier=app_arn),
        lambda r: r["Status"] in ("READY", "ERROR"),
        "application processing",
        budget_s=600.0,
    )
    assert app["Status"] == "READY", f"application ended {app['Status']!r}: {app.get('StatusReason')!r}"

    group_arn = gls.create_stream_group(
        Description="sim2real-url-revocation-group",
        StreamClass="gen6n_small",
        LocationConfigurations=[
            {"LocationName": ctx.region, "AlwaysOnCapacity": 0, "MaximumCapacity": 12}
        ],
        Tags={"sim2real": CHECK},
    )["Arn"]
    ctx.on_cleanup(
        lambda: _delete_and_wait(
            ctx,
            lambda: gls.delete_stream_group(Identifier=group_arn),
            lambda: gls.get_stream_group(Identifier=group_arn),
            "stream group",
        )
    )
    group = _wait(
        ctx,
        lambda: gls.get_stream_group(Identifier=group_arn),
        lambda r: r["Status"] in ("ACTIVE", "ERROR", "ACTIVE_WITH_ERRORS"),
        "stream group activation",
    )
    assert group["Status"] == "ACTIVE", f"stream group ended {group['Status']!r}"

    gls.associate_applications(Identifier=group_arn, ApplicationIdentifiers=[app_arn])
    _wait(
        ctx,
        lambda: gls.get_application(Identifier=app_arn),
        lambda r: any(
            s.get("Location") == ctx.region and s.get("Status") == "COMPLETED"
            for s in r.get("ReplicationStatuses", [])
        ),
        "application replication to the stream group's location",
        budget_s=600.0,
    )

    issued = {}
    for limit in (2, 5):
        url_id = gls.create_stream_url(
            Identifier=group_arn,
            ApplicationIdentifier=app_arn,
            Protocol="WebRTC",
            UrlExpiresAfterMinutes=30,
            Locations=[ctx.region],
            UsageLimit=limit,
        )["StreamUrlId"]
        ctx.on_cleanup(
            _teardown(
                lambda u=url_id: gls.revoke_stream_url(Identifier=group_arn, StreamUrlIdentifier=u),
                _GONE,
            )
        )
        issued[url_id] = limit
        before = gls.get_stream_url(Identifier=group_arn, StreamUrlIdentifier=url_id)
        assert before["Status"] == "ACTIVE", f"a new stream URL read {before['Status']!r}, not ACTIVE"
        assert "StatusReason" not in before, (
            f"an ACTIVE stream URL carried a StatusReason: {before.get('StatusReason')!r}"
        )
    assert len(issued) == 2, "two stream URLs from one group shared an id"

    _delete_and_wait(
        ctx,
        lambda: gls.delete_stream_group(Identifier=group_arn),
        lambda: gls.get_stream_group(Identifier=group_arn),
        "stream group",
    )

    listed = _wait(
        ctx,
        lambda: [u for u in _urls_of_group(gls, group_arn) if u.get("StreamUrlId") in issued],
        lambda found: len(found) == 2 and all(u.get("Status") == "REVOKED" for u in found),
        "revocation of both of the deleted group's stream URLs",
        budget_s=300.0,
    )
    for after in listed:
        limit = issued[after["StreamUrlId"]]
        assert after.get("StatusReason") == "streamGroupDeleted", (
            f"revoked URL's StatusReason was {after.get('StatusReason')!r}, not 'streamGroupDeleted'"
        )
        assert after.get("StreamGroupArn") == group_arn, (
            "a revoked URL no longer names the stream group it was issued by"
        )
        assert after.get("ApplicationArn") == app_arn, (
            "a revoked URL no longer names the application it streams"
        )
        assert after.get("UsageLimit") == limit, (
            f"UsageLimit read {after.get('UsageLimit')!r}, not {limit}"
        )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
