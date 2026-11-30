"""update-stream-group-unassociated-default-application-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-stream-group-unassociated-default-application-rejected"
GROUP = "state"
SERVICES = ["gameliftstreams"]

_READY_WAIT_S = 900.0
_ACTIVE_WAIT_S = 900.0
_GONE_WAIT_S = 1500.0
_TRACE = re.compile(r" \(Internal ID: [0-9a-f-]+\)$")


def _refusal(call):
    """(code, message without its trace suffix) of a refused call; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], _TRACE.sub("", err.get("Message", ""))
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _poll(ctx, read, done, budget_s: float, what: str):
    left = ctx.time_left()
    if left is not None:
        budget_s = max(min(budget_s, left - 30.0), 0.0)
    deadline = time.monotonic() + budget_s
    nap = 2.0
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(nap)
        nap = min(nap * 1.5, 15.0)


def _arn_shape(ctx, kind: str, prefix: str):
    """The full ARN shape of this account's GameLift Streams resource of ``kind``."""
    return re.compile(
        rf"arn:aws:gameliftstreams:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
        rf"{kind}/{prefix}-[A-Za-z0-9]+"
    )


def _state(read):
    try:
        return read()["Status"]
    except ClientError as exc:
        return exc.response["Error"]["Code"]


def _remove(ctx, delete, read, label: str):
    """Delete, then wait until the read answers not-found; other errors raise."""

    def undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _poll(ctx, lambda: _state(read), lambda s: s == "ResourceNotFoundException", _GONE_WAIT_S, label)

    return undo


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateStreamGroup refuses a READY application as default until it is associated with the
    group; the refusal leaves the default unchanged and the same call succeeds once associated.

    Reference: https://docs.aws.amazon.com/gameliftstreams/latest/apireference/API_UpdateStreamGroup.html
    """
    gls = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")
    labels = {"sim2real": CHECK}

    bucket = ctx.unique_name("sim2real-behav-glsupd-")
    obj = "build/play.sh"
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: s3.delete_bucket(Bucket=bucket))
    s3.put_object(Bucket=bucket, Key=obj, Body=b"#!/bin/sh\ntrue\n")
    ctx.on_cleanup(lambda: s3.delete_object(Bucket=bucket, Key=obj))

    made = {}
    drops = {}
    for role in ("linked", "outsider"):
        app = gls.create_application(
            Description=ctx.unique_name(f"sim2real-behav-{role}-"),
            RuntimeEnvironment={"Type": "UBUNTU", "Version": "22_04_LTS"},
            ExecutablePath="play.sh",
            ApplicationSourceUri=f"s3://{bucket}/build",
            Tags=labels,
        )
        arn = app["Arn"]
        drops[role] = _remove(ctx, lambda arn=arn: gls.delete_application(Identifier=arn),
                              lambda arn=arn: gls.get_application(Identifier=arn),
                              "application deletion")
        ctx.on_cleanup(drops[role])
        assert _arn_shape(ctx, "application", "a").fullmatch(arn), (
            f"CreateApplication returned an ARN of unexpected shape ({len(arn)} chars)"
        )
        made[role] = arn
    linked, outsider = made["linked"], made["outsider"]
    for arn in (linked, outsider):
        done = _poll(ctx, lambda arn=arn: gls.get_application(Identifier=arn),
                     lambda r: r["Status"] not in ("INITIALIZED", "PROCESSING"),
                     _READY_WAIT_S, "application processing")
        assert done["Status"] == "READY", (
            f"application ended {done['Status']!r} ({done.get('StatusReason')!r}), not READY"
        )

    sg = gls.create_stream_group(
        Description=ctx.unique_name("sim2real-behav-glsupd-sg-"),
        StreamClass="gen4n_high",
        LocationConfigurations=[{"LocationName": ctx.region, "AlwaysOnCapacity": 0,
                                 "TargetIdleCapacity": 0, "MaximumCapacity": 2}],
        DefaultApplicationIdentifier=linked,
        Tags=labels,
    )["Arn"]
    drop_group = _remove(ctx, lambda: gls.delete_stream_group(Identifier=sg),
                         lambda: gls.get_stream_group(Identifier=sg),
                         "stream group deletion")
    ctx.on_cleanup(drop_group)
    assert _arn_shape(ctx, "streamgroup", "sg").fullmatch(sg), (
        f"CreateStreamGroup returned an ARN of unexpected shape ({len(sg)} chars)"
    )
    ready = _poll(ctx, lambda: gls.get_stream_group(Identifier=sg),
                  lambda r: r["Status"] not in ("ACTIVATING", "UPDATING_LOCATIONS"),
                  _ACTIVE_WAIT_S, "stream group activation")
    assert ready["Status"] == "ACTIVE", (
        f"stream group ended {ready['Status']!r} ({ready.get('StatusReason')!r}), not ACTIVE"
    )
    assert ready["DefaultApplication"]["Arn"] == linked, (
        f"the default given at creation was not kept: {ready.get('DefaultApplication')!r}"
    )

    # Positive control on the same group: naming the associated application is accepted.
    same = gls.update_stream_group(Identifier=sg, DefaultApplicationIdentifier=linked)
    assert same["DefaultApplication"]["Arn"] == linked, (
        f"re-setting the associated default answered {same.get('DefaultApplication')!r}"
    )

    got = _refusal(lambda: gls.update_stream_group(Identifier=sg,
                                                   DefaultApplicationIdentifier=outsider))
    code, message = got
    assert code == "ValidationException", (
        f"naming an unassociated application as default answered {code!r}"
    )
    assert message.startswith("Application '") and message.endswith(
        "' cannot be set as default because it is not currently associated with the stream group"
    ), f"naming an unassociated application as default gave the message {message!r}"

    held = gls.get_stream_group(Identifier=sg)
    assert held["DefaultApplication"]["Arn"] == linked, (
        f"the refused update moved the default: {held.get('DefaultApplication')!r}"
    )
    assert held["AssociatedApplications"] == [linked], (
        f"the refused update changed the associations to {len(held['AssociatedApplications'])} "
        "application(s), expected only the original"
    )
    stray = gls.get_application(Identifier=outsider)
    assert stray["AssociatedStreamGroups"] == [], (
        f"the refused application now lists {len(stray['AssociatedStreamGroups'])} stream group(s)"
    )

    gls.associate_applications(Identifier=sg, ApplicationIdentifiers=[outsider])
    _poll(ctx, lambda: gls.get_stream_group(Identifier=sg),
          lambda r: set(r.get("AssociatedApplications", [])) == {linked, outsider},
          120.0, "the second association")
    moved = gls.update_stream_group(Identifier=sg, DefaultApplicationIdentifier=outsider)
    assert moved["DefaultApplication"]["Arn"] == outsider, (
        f"once associated, the update answered default {moved.get('DefaultApplication')!r}"
    )
    final = _poll(ctx, lambda: gls.get_stream_group(Identifier=sg),
                  lambda r: r.get("DefaultApplication", {}).get("Arn") == outsider,
                  120.0, "the default moving to the newly associated application")
    assert final["Status"] == "ACTIVE", f"stream group left ACTIVE: {final['Status']!r}"

    # Applications stay held by the group until its deletion completes.
    drop_group()
    drops["outsider"]()
    drops["linked"]()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
