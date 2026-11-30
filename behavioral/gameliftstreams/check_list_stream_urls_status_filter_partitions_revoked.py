"""list-stream-urls-status-filter-partitions-revoked."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-stream-urls-status-filter-partitions-revoked"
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


def _urls_of_group(gls, group_arn: str, status: str) -> list:
    """IDs of the group's stream URLs that ListStreamUrls returns under one Status filter."""
    found, token = [], None
    while True:
        kw = {"StreamGroupIdentifier": group_arn, "Status": status, "MaxResults": 100}
        if token:
            kw["NextToken"] = token
        page = gls.list_stream_urls(**kw)
        found += [u.get("StreamUrlId") for u in page.get("Items", [])]
        token = page.get("NextToken")
        if not token:
            return sorted(found)


def _source_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-glsflt-src-").lower()[:63]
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
                "Sid": "ServiceFetchesBuild",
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


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListStreamUrls with a Status filter returns only the group's URLs in that status: once one
    of two URLs is revoked, ACTIVE lists the other alone and REVOKED lists the revoked one alone.
    """
    gls = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")
    bucket = _source_bucket(ctx, s3)

    app_arn = gls.create_application(
        Description="sim2real-url-filter-app",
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
        Description="sim2real-url-filter-group",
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

    issued = []
    for minutes in (20, 40):
        url_id = gls.create_stream_url(
            Identifier=group_arn,
            ApplicationIdentifier=app_arn,
            Protocol="WebRTC",
            UrlExpiresAfterMinutes=minutes,
            Locations=[ctx.region],
        )["StreamUrlId"]
        ctx.on_cleanup(
            _teardown(
                lambda u=url_id: gls.revoke_stream_url(Identifier=group_arn, StreamUrlIdentifier=u),
                _GONE,
            )
        )
        issued.append(url_id)
    kept, revoked = issued

    both = _wait(
        ctx,
        lambda: _urls_of_group(gls, group_arn, "ACTIVE"),
        lambda ids: len(ids) == 2,
        "both new URLs under the ACTIVE filter",
        budget_s=120.0,
    )
    assert both == sorted(issued), "the ACTIVE filter listed other URLs than the two issued"

    gls.revoke_stream_url(Identifier=group_arn, StreamUrlIdentifier=revoked)
    active = _wait(
        ctx,
        lambda: _urls_of_group(gls, group_arn, "ACTIVE"),
        lambda ids: len(ids) == 1,
        "the revoked URL leaving the ACTIVE filter",
        budget_s=120.0,
    )
    assert active == [kept], "after one revocation, ACTIVE did not list only the URL still live"
    gone = _wait(
        ctx,
        lambda: _urls_of_group(gls, group_arn, "REVOKED"),
        lambda ids: len(ids) == 1,
        "the revoked URL under the REVOKED filter",
        budget_s=120.0,
    )
    assert gone == [revoked], "REVOKED did not list only the URL that was revoked"
    assert _urls_of_group(gls, group_arn, "EXPIRED") == [], "an unexpired URL listed as EXPIRED"
    state = gls.get_stream_url(Identifier=group_arn, StreamUrlIdentifier=kept)["Status"]
    assert state == "ACTIVE", f"revoking a sibling moved the kept URL to {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
