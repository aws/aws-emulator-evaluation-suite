"""disassociate-default-application-promotes-remaining-one."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disassociate-default-application-promotes-remaining-one"
GROUP = "state"
SERVICES = ["gameliftstreams"]

_LAUNCHER = b"#!/bin/sh\nexit 0\n"
_APP_ID = re.compile(r"a-[A-Za-z0-9]{9}")
_GROUP_ID = re.compile(r"sg-[A-Za-z0-9]{9}")


def _bound(ctx, budget_s):
    """``budget_s`` cut to what the runner leaves this check, less a margin to report in."""
    left = ctx.time_left()
    return budget_s if left is None else max(1.0, min(budget_s, left - 15.0))


def _wait_for(ctx, read, done, *, budget_s):
    """Poll ``read()`` until ``done(value)``; raise quoting the last value when the budget ends."""
    budget_s = _bound(ctx, budget_s)
    stop = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"no terminal state within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _gone(ctx, read, *, budget_s):
    """Poll ``read()`` until it answers ResourceNotFoundException."""
    budget_s = _bound(ctx, budget_s)
    stop = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"resource still readable after {budget_s:.0f}s of deletion")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _drop_bucket(s3, bucket):
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        for obj in listed:
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_application(ctx, gls, app_id):
    try:
        gls.delete_application(Identifier=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _gone(ctx, lambda: gls.get_application(Identifier=app_id), budget_s=40)


def _drop_stream_group(ctx, gls, group_id):
    try:
        gls.delete_stream_group(Identifier=group_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    # Deletion runs for minutes after it is accepted; the teardown confirms it was accepted.
    _wait_for(
        ctx,
        lambda: _status_or_gone(gls, group_id),
        lambda status: status in ("DELETING", None),
        budget_s=40,
    )


def _status_or_gone(gls, group_id):
    try:
        return gls.get_stream_group(Identifier=group_id)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _application(ctx, gls, bucket, label):
    app = gls.create_application(
        Description=ctx.unique_name(f"sim2real-gls-{label}-"),
        RuntimeEnvironment={"Type": "UBUNTU", "Version": "22_04_LTS"},
        ExecutablePath="start.sh",
        ApplicationSourceUri=f"s3://{bucket}/bundle/",
        Tags={"sim2real": CHECK},
    )
    app_id = app["Id"]
    ctx.on_cleanup(lambda: _drop_application(ctx, gls, app_id))
    assert _APP_ID.fullmatch(app_id), f"CreateApplication returned Id {app_id!r}"
    assert app["Arn"] == (
        f"arn:aws:gameliftstreams:{ctx.region}:{ctx.account}:application/{app_id}"
    ), f"CreateApplication returned Arn {app['Arn']!r}"
    return app


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Disassociating a stream group's default application promotes a remaining one to default,
    and unlinking the last one leaves no default; each unlinked application can then be deleted.
    """
    s3 = ctx.client("s3")
    gls = ctx.client("gameliftstreams")

    bucket = ctx.unique_name("sim2real-gls-dflt-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_object(Bucket=bucket, Key="bundle/start.sh", Body=_LAUNCHER)

    first = _application(ctx, gls, bucket, "dflt-first")
    second = _application(ctx, gls, bucket, "dflt-second")

    group = gls.create_stream_group(
        Description=ctx.unique_name("sim2real-gls-dflt-sg-"),
        StreamClass="gen6n_small",
        LocationConfigurations=[
            {"LocationName": ctx.region, "AlwaysOnCapacity": 0, "MaximumCapacity": 0}
        ],
        Tags={"sim2real": CHECK},
    )
    group_id = group["Id"]
    ctx.on_cleanup(lambda: _drop_stream_group(ctx, gls, group_id))
    assert _GROUP_ID.fullmatch(group_id), f"CreateStreamGroup returned Id {group_id!r}"
    assert group["Arn"] == (
        f"arn:aws:gameliftstreams:{ctx.region}:{ctx.account}:streamgroup/{group_id}"
    ), f"CreateStreamGroup returned Arn {group['Arn']!r}"

    for app in (first, second):
        settled = _wait_for(
            ctx,
            lambda a=app: gls.get_application(Identifier=a["Id"]),
            lambda a: a["Status"] not in ("INITIALIZED", "PROCESSING"),
            budget_s=600,
        )
        assert settled["Status"] == "READY", f"application settled at {settled['Status']!r}"
    active = _wait_for(
        ctx,
        lambda: gls.get_stream_group(Identifier=group_id),
        lambda g: g["Status"] not in ("ACTIVATING", "UPDATING_LOCATIONS"),
        budget_s=600,
    )
    assert active["Status"] == "ACTIVE", f"stream group settled at {active['Status']!r}"

    gls.associate_applications(Identifier=group_id, ApplicationIdentifiers=[first["Id"]])
    gls.associate_applications(Identifier=group_id, ApplicationIdentifiers=[second["Arn"]])
    linked = gls.get_stream_group(Identifier=group_id)
    assert sorted(linked.get("AssociatedApplications", [])) == sorted(
        [first["Arn"], second["Arn"]]
    ), f"the group lists {linked.get('AssociatedApplications')!r} after two links"
    assert linked.get("DefaultApplication", {}).get("Arn") == first["Arn"], (
        f"the first linked application is not the default: {linked.get('DefaultApplication')!r}"
    )

    out = gls.disassociate_applications(
        Identifier=group_id, ApplicationIdentifiers=[first["Arn"]]
    )
    # The response lists the applications that stay associated, not the ones removed.
    assert out.get("ApplicationArns") == [second["Arn"]], (
        f"DisassociateApplications reported {out.get('ApplicationArns')!r} as still associated"
    )
    after = gls.get_stream_group(Identifier=group_id)
    assert after.get("AssociatedApplications") == [second["Arn"]], (
        f"the group lists {after.get('AssociatedApplications')!r} after the unlink"
    )
    assert after.get("DefaultApplication", {}).get("Arn") == second["Arn"], (
        f"the remaining application was not promoted to default: {after.get('DefaultApplication')!r}"
    )
    unlinked = gls.get_application(Identifier=first["Id"])
    assert unlinked.get("AssociatedStreamGroups", []) == [], (
        f"the unlinked application still lists {unlinked.get('AssociatedStreamGroups')!r}"
    )
    still = gls.get_application(Identifier=second["Id"])
    assert still.get("AssociatedStreamGroups") == [group["Arn"]], (
        f"the remaining application lists {still.get('AssociatedStreamGroups')!r}"
    )

    gls.delete_application(Identifier=first["Id"])
    _gone(ctx, lambda: gls.get_application(Identifier=first["Id"]), budget_s=300)

    last = gls.disassociate_applications(
        Identifier=group_id, ApplicationIdentifiers=[second["Arn"]]
    )
    assert last.get("ApplicationArns") == [], (
        f"unlinking the last application left {last.get('ApplicationArns')!r} associated"
    )
    emptied = gls.get_stream_group(Identifier=group_id)
    assert emptied.get("AssociatedApplications", []) == [], (
        f"the group lists {emptied.get('AssociatedApplications')!r} with nothing linked"
    )
    assert "DefaultApplication" not in emptied, (
        f"the group keeps a default with nothing linked: {emptied['DefaultApplication']!r}"
    )
    gls.delete_application(Identifier=second["Id"])
    _gone(ctx, lambda: gls.get_application(Identifier=second["Id"]), budget_s=300)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
