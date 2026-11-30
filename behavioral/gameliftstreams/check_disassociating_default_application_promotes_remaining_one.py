"""disassociating-default-application-promotes-remaining-one."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disassociating-default-application-promotes-remaining-one"
GROUP = "state"
SERVICES = ["gameliftstreams"]

_READY_WAIT_S = 900.0
_ACTIVE_WAIT_S = 900.0
_GONE_WAIT_S = 1500.0
_TRACE = re.compile(r" \(Internal ID: [0-9a-f-]+\)$")


def _bare(message: str) -> str:
    """The service message without its per-request trace suffix."""
    return _TRACE.sub("", message or "")


def _wait_for(ctx, read, done, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when the budget is spent."""
    left = ctx.time_left()
    if left is not None:
        budget_s = max(min(budget_s, left - 30.0), 0.0)
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _arn_of(ctx, kind: str, prefix: str):
    """The full ARN shape of this account's GameLift Streams resource of ``kind``."""
    return re.compile(
        rf"arn:aws:gameliftstreams:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
        rf"{kind}/{prefix}-[A-Za-z0-9]+"
    )


def _status_or_code(read):
    try:
        return read()["Status"]
    except ClientError as exc:
        return exc.response["Error"]["Code"]


def _drop_group(ctx, gls, arn: str) -> None:
    try:
        gls.delete_stream_group(Identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_for(
        ctx,
        lambda: _status_or_code(lambda: gls.get_stream_group(Identifier=arn)),
        lambda s: s == "ResourceNotFoundException",
        _GONE_WAIT_S,
        "stream group deletion",
    )


def _drop_app(ctx, gls, arn: str) -> None:
    try:
        gls.delete_application(Identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_for(
        ctx,
        lambda: _status_or_code(lambda: gls.get_application(Identifier=arn)),
        lambda s: s == "ResourceNotFoundException",
        _GONE_WAIT_S,
        "application deletion",
    )


def _empty_bucket_then_delete(s3, bucket: str, key: str) -> None:
    for undo in (lambda: s3.delete_object(Bucket=bucket, Key=key),
                 lambda: s3.delete_bucket(Bucket=bucket)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Disassociating a stream group's default application makes the one still associated the
    default, and both the group and the released application report the new links.

    Reference: https://docs.aws.amazon.com/gameliftstreams/latest/apireference/API_DisassociateApplications.html
    """
    gls = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")
    tag = {"sim2real": CHECK}

    bucket = ctx.unique_name("sim2real-behav-glsdef-")
    key = "game/launch.sh"
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _empty_bucket_then_delete(s3, bucket, key))
    s3.put_object(Bucket=bucket, Key=key, Body=b"#!/bin/sh\nsleep 1\n")

    apps = []
    for label in ("first", "second"):
        made = gls.create_application(
            Description=ctx.unique_name(f"sim2real-behav-{label}-"),
            RuntimeEnvironment={"Type": "UBUNTU", "Version": "22_04_LTS"},
            ExecutablePath="launch.sh",
            ApplicationSourceUri=f"s3://{bucket}/game",
            Tags=tag,
        )
        ctx.on_cleanup(lambda arn=made["Arn"]: _drop_app(ctx, gls, arn))
        assert _arn_of(ctx, "application", "a").fullmatch(made["Arn"]), (
            f"CreateApplication returned an ARN of unexpected shape ({len(made['Arn'])} chars)"
        )
        apps.append(made["Arn"])
    first, second = apps
    for arn in apps:
        settled = _wait_for(
            ctx,
            lambda arn=arn: gls.get_application(Identifier=arn),
            lambda r: r["Status"] not in ("INITIALIZED", "PROCESSING"),
            _READY_WAIT_S,
            "application processing",
        )
        assert settled["Status"] == "READY", (
            f"application ended {settled['Status']!r} ({settled.get('StatusReason')!r}), not READY"
        )

    group = gls.create_stream_group(
        Description=ctx.unique_name("sim2real-behav-glsdef-sg-"),
        StreamClass="gen4n_high",
        LocationConfigurations=[{"LocationName": ctx.region, "AlwaysOnCapacity": 0,
                                 "TargetIdleCapacity": 0, "MaximumCapacity": 2}],
        Tags=tag,
    )
    sg = group["Arn"]
    ctx.on_cleanup(lambda: _drop_group(ctx, gls, sg))
    assert _arn_of(ctx, "streamgroup", "sg").fullmatch(sg), (
        f"CreateStreamGroup returned an ARN of unexpected shape ({len(sg)} chars)"
    )
    live = _wait_for(
        ctx,
        lambda: gls.get_stream_group(Identifier=sg),
        lambda r: r["Status"] not in ("ACTIVATING", "UPDATING_LOCATIONS"),
        _ACTIVE_WAIT_S,
        "stream group activation",
    )
    assert live["Status"] == "ACTIVE", (
        f"stream group ended {live['Status']!r} ({live.get('StatusReason')!r}), not ACTIVE"
    )

    gls.associate_applications(Identifier=sg, ApplicationIdentifiers=[first])
    gls.associate_applications(Identifier=sg, ApplicationIdentifiers=[second])
    linked = _wait_for(
        ctx,
        lambda: gls.get_stream_group(Identifier=sg),
        lambda r: set(r.get("AssociatedApplications", [])) == {first, second},
        120.0,
        "both applications associated",
    )
    assert linked["DefaultApplication"]["Arn"] == first, (
        "the first application associated with a group that had no default should be the "
        f"default; DefaultApplication is {linked.get('DefaultApplication')!r}"
    )

    released = gls.disassociate_applications(Identifier=sg, ApplicationIdentifiers=[first])
    # The answer lists the applications the group still holds, not the ones released.
    still = released["ApplicationArns"]
    assert still == [second], (
        f"DisassociateApplications listed {len(still)} ARN(s) (released one among them: "
        f"{first in still}, remaining one among them: {second in still}); expected only the "
        "application still associated"
    )
    assert released["Arn"] == sg, "DisassociateApplications answered for a different stream group"

    after = _wait_for(
        ctx,
        lambda: gls.get_stream_group(Identifier=sg),
        lambda r: r.get("AssociatedApplications") == [second],
        120.0,
        "only the second application associated",
    )
    assert after["DefaultApplication"]["Arn"] == second, (
        "after the default application was disassociated the remaining associated application "
        f"should be the default; DefaultApplication is {after.get('DefaultApplication')!r}"
    )
    assert after["Status"] == "ACTIVE", f"stream group left ACTIVE: {after['Status']!r}"

    freed = _wait_for(
        ctx,
        lambda: gls.get_application(Identifier=first),
        lambda r: r.get("AssociatedStreamGroups") == [],
        120.0,
        "the released application listing no stream group",
    )
    assert freed["Status"] == "READY", f"released application left READY: {freed['Status']!r}"
    kept = gls.get_application(Identifier=second)
    assert kept["AssociatedStreamGroups"] == [sg], (
        f"the remaining application lists {len(kept['AssociatedStreamGroups'])} stream group(s), "
        "expected exactly this one"
    )

    # A released application is no longer held by the group, so it can be deleted at once.
    _drop_app(ctx, gls, first)
    code, message = "", ""
    try:
        gls.get_application(Identifier=first)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = _bare(exc.response["Error"].get("Message", ""))
    assert code == "ResourceNotFoundException", f"reading the deleted application answered {code!r}"
    assert message.startswith("Resource '") and message.endswith("' does not exist"), (
        f"reading the deleted application gave the not-found message {message!r}"
    )

    # The group holds the second application until its own deletion completes.
    _drop_group(ctx, gls, sg)
    _drop_app(ctx, gls, second)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
