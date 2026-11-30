"""list-applications-reflects-create-update-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-applications-reflects-create-update-and-delete"
GROUP = "state"
SERVICES = ["gameliftstreams"]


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


def _wait_for(read, done, what, budget_s=600.0):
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
        pause = min(pause * 2, 10.0)


def _listed(gls, app_id):
    """Every ListApplications summary carrying ``app_id``, read across all pages."""
    found = []
    for page in gls.get_paginator("list_applications").paginate(PaginationConfig={"PageSize": 10}):
        found.extend(item for item in page["Items"] if item["Id"] == app_id)
    return found


def _stable(message):
    """The message without the per-request ``(Internal ID: ...)`` suffix the service appends."""
    head, sep, tail = message.rpartition(" (Internal ID: ")
    assert sep and tail.endswith(")"), f"message lacks its '(Internal ID: ...)' suffix: {message!r}"
    return head


def _source_bucket(ctx, s3):
    """A bucket holding a one-file Linux build that the service principal of this account may read."""
    bucket = ctx.unique_name("sim2real-glsla-")
    where = {} if ctx.region == "us-east-1" else {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **({"CreateBucketConfiguration": where} if where else {}))
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="game/launch.sh", Body=b"#!/bin/sh\nsleep 1\n")
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_object(Bucket=bucket, Key="game/launch.sh"), "NoSuchBucket")
    )
    statement = {
        "Sid": "StreamsReadsBuild",
        "Effect": "Allow",
        "Principal": {"Service": "gameliftstreams.amazonaws.com"},
        "Action": ["s3:GetObject", "s3:ListBucket"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }
    s3.put_bucket_policy(
        Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [statement]})
    )
    return bucket


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListApplications lists a new application once, as GetApplication describes it, follows an
    UpdateApplication description change, and stops listing the application once it is deleted.

    Reference: https://docs.aws.amazon.com/gameliftstreams/latest/apireference/API_ListApplications.html
    Reference: https://docs.aws.amazon.com/gameliftstreams/latest/developerguide/applications.html
    """
    gls = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")
    bucket = _source_bucket(ctx, s3)

    first_label = ctx.unique_name("sim2real-listed-a")[:80]
    created = gls.create_application(
        Description=first_label,
        RuntimeEnvironment={"Type": "UBUNTU", "Version": "22_04_LTS"},
        ExecutablePath="launch.sh",
        ApplicationSourceUri=f"s3://{bucket}/game",
        Tags={"sim2real": CHECK},
    )
    app_id, app_arn = created["Id"], created["Arn"]
    ctx.on_cleanup(
        _teardown(lambda a=app_arn: gls.delete_application(Identifier=a), "ResourceNotFoundException")
    )

    ready = _wait_for(
        lambda: gls.get_application(Identifier=app_arn),
        lambda r: r["Status"] in ("READY", "ERROR"),
        "a terminal application status",
    )
    assert ready["Status"] == "READY", (
        f"application ended {ready['Status']!r} ({ready.get('StatusReason')!r}), expected READY"
    )

    rows = _wait_for(
        lambda: _listed(gls, app_id),
        lambda r: len(r) == 1 and r[0].get("Status") == "READY",
        "the new application listed once as READY",
    )
    row = rows[0]
    assert row["Arn"] == app_arn, f"listed Arn differs from the created one: {row['Arn']!r}"
    assert row["Description"] == first_label, f"listed Description is {row.get('Description')!r}"
    assert row["RuntimeEnvironment"] == {"Type": "UBUNTU", "Version": "22_04_LTS"}, (
        f"listed RuntimeEnvironment is {row.get('RuntimeEnvironment')!r}"
    )
    assert row["CreatedAt"] == ready["CreatedAt"], (
        f"listed CreatedAt {row.get('CreatedAt')!r} differs from GetApplication's {ready['CreatedAt']!r}"
    )

    second_label = ctx.unique_name("sim2real-listed-b")[:80]
    updated = gls.update_application(Identifier=app_arn, Description=second_label)
    assert updated["Description"] == second_label, (
        f"UpdateApplication answered Description {updated.get('Description')!r}"
    )
    rows = _wait_for(
        lambda: _listed(gls, app_id),
        lambda r: len(r) == 1 and r[0].get("Description") == second_label,
        "the updated description in the listing",
    )
    assert rows[0]["Arn"] == app_arn, f"the updated row names another Arn: {rows[0]['Arn']!r}"
    fetched = gls.get_application(Identifier=app_arn)
    assert fetched["Description"] == second_label, (
        f"GetApplication still reads Description {fetched.get('Description')!r} after the update"
    )

    gls.delete_application(Identifier=app_arn)
    gone = _wait_for(lambda: _listed(gls, app_id), lambda r: r == [], "the deleted application unlisted")
    assert gone == [], f"the deleted application is still listed: {gone!r}"

    try:
        leftover = gls.get_application(Identifier=app_arn)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = _stable(exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"GetApplication still answers for the deleted application: {leftover!r}")
    assert code == "ResourceNotFoundException", (
        f"GetApplication on the deleted application answered {code!r}: {message!r}"
    )
    assert message.startswith("Resource '") and message.endswith("' does not exist"), (
        f"the not-found message has another form: {message!r}"
    )
    assert app_arn in message, f"the not-found message does not name the application: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
