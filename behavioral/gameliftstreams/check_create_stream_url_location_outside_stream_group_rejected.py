"""create-stream-url-location-outside-stream-group-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-stream-url-location-outside-stream-group-rejected"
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
    bucket = ctx.unique_name("sim2real-glsloc-src-").lower()[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="game/launch.sh", Body=b"#!/bin/bash\nexec sleep 1800\n")
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_object(Bucket=bucket, Key="game/launch.sh"), "NoSuchBucket")
    )
    read_grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "LetStreamsFetchBuild",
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


_ID_TAIL = re.compile(r" \(Internal ID: [0-9a-f-]+\)$")


def _error(fn) -> tuple:
    """The (code, message) ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        message = exc.response["Error"]["Message"]
        # The service appends a per-request id; what precedes it is the stable message.
        tail = _ID_TAIL.search(message)
        assert tail, f"no trailing request id in {message!r}"
        return exc.response["Error"]["Code"], message[: tail.start()]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stream URL may only name locations its stream group serves: a location outside the
    group is refused and no URL is issued, while the group's own location is accepted.
    """
    gls = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")
    bucket = _source_bucket(ctx, s3)

    app_arn = gls.create_application(
        Description="sim2real-url-location-app",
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
        Description="sim2real-url-location-group",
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
    served = sorted(s["LocationName"] for s in group.get("LocationStates", []))
    assert served == [ctx.region], f"the group serves {served!r}, not only {ctx.region!r}"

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

    outside = "us-east-1" if ctx.region != "us-east-1" else "us-east-2"
    request = {
        "Identifier": group_arn,
        "ApplicationIdentifier": app_arn,
        "Protocol": "WebRTC",
        "UrlExpiresAfterMinutes": 30,
    }
    code, message = _error(lambda: gls.create_stream_url(Locations=[outside], **request))
    assert code == "ValidationException", f"refusal code was {code!r}: {message!r}"
    assert message.startswith("Locations do not exist in stream group '"), (
        f"refusal message was {message!r}"
    )
    assert message.endswith(f"': {outside}"), (
        f"refusal message does not end by naming {outside!r}: {message!r}"
    )
    assert _urls_of_group(gls, group_arn) == [], "a refused request still issued a stream URL"

    issued = gls.create_stream_url(Locations=[ctx.region], **request)
    url_id = issued["StreamUrlId"]
    ctx.on_cleanup(
        _teardown(
            lambda: gls.revoke_stream_url(Identifier=group_arn, StreamUrlIdentifier=url_id),
            _GONE,
        )
    )
    stored = gls.get_stream_url(Identifier=group_arn, StreamUrlIdentifier=url_id)
    assert stored.get("Locations") == [ctx.region], (
        f"the issued URL reads Locations {stored.get('Locations')!r}"
    )
    assert stored.get("Status") == "ACTIVE", f"the issued URL reads {stored.get('Status')!r}"
    listed = _wait(
        ctx,
        lambda: _urls_of_group(gls, group_arn),
        lambda found: len(found) >= 1,
        "the issued stream URL in the group's listing",
        budget_s=120.0,
    )
    ids = [u.get("StreamUrlId") for u in listed]
    assert ids == [url_id], f"the group's URLs are {len(ids)} entries, expected only the issued one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
