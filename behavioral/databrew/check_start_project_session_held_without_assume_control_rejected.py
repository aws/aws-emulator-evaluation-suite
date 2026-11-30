"""start-project-session-held-without-assume-control-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-project-session-held-without-assume-control-rejected"
GROUP = "project-sessions"
SERVICES = ["databrew"]

_ROWS = "city,temp_c\nOslo,4\nLima,19\nPerth,23\n"
_ROLE_WAIT_S = 120
_PROJECT_GONE_WAIT_S = 240
# ClientSessionId as the DataBrew model constrains it.
_SESSION_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9-]{0,254}")


def _refusal(call):
    """``(code, message)`` from the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _assert_conflict(call, project, holder, what):
    """``call`` is refused with ConflictException saying ``project`` is in use by the ``holder``
    DescribeProject reports as OpenedBy; returns the message.
    """
    code, message = _refusal(call)
    assert code == "ConflictException", f"{what} answered code {code!r}: {message!r}"
    assert message.startswith(f"The project {project} is already in use by "), f"{what} answered {message!r}"
    assert message.endswith(f" by {holder}."), f"{what} does not name the session holder OpenedBy reports"
    return message


def _quiet_if_missing(undo, *missing):
    """Wrap ``undo`` for cleanup; only the ``missing`` codes mean the resource is already gone."""

    def wrapped():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return wrapped


def _window(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 30))


def _after_role_settles(ctx, call):
    """Run ``call``, retrying (bounded) while the freshly created role is not yet usable."""
    deadline = time.monotonic() + _window(ctx, _ROLE_WAIT_S)
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException"):
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 20))
    return None


def _drop_project(ctx, db, name):
    """Delete the project and wait until DescribeProject no longer finds it."""
    try:
        db.delete_project(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _window(ctx, _PROJECT_GONE_WAIT_S)
    pause = 1.0
    while True:
        try:
            db.describe_project(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"project {name} still described after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _source_bucket(ctx, s3):
    name = ctx.unique_name("sim2real-dbps-")
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)

    def empty_then_delete():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if objs:
                s3.delete_objects(Bucket=name, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_quiet_if_missing(empty_then_delete, "NoSuchBucket"))
    return name


def _project_role(ctx, iam, bucket):
    name = ctx.unique_name("sim2real-dbps-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "databrew.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(_quiet_if_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    read = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                # The project policy the DataBrew guide documents: a session also writes back.
                "Action": [
                    "s3:GetObject",
                    "s3:PutObject",
                    "s3:PutBucketCORS",
                    "s3:DeleteObject",
                    "s3:ListBucket",
                    "s3:GetBucketLocation",
                ],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            }
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="project-data", PolicyDocument=json.dumps(read))
    ctx.on_cleanup(
        _quiet_if_missing(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="project-data"), "NoSuchEntity"
        )
    )
    return arn


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """While a project's session is open, StartProjectSession without AssumeControl is refused
    with ConflictException; with AssumeControl it succeeds and hands out a new session id.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    db = ctx.client("databrew")

    bucket = _source_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="weather.csv", Body=_ROWS.encode())
    role_arn = _project_role(ctx, iam, bucket)

    dataset = ctx.unique_name("sim2real-dbps-ds-")
    db.create_dataset(
        Name=dataset, Format="CSV", Input={"S3InputDefinition": {"Bucket": bucket, "Key": "weather.csv"}}
    )
    ctx.on_cleanup(_quiet_if_missing(lambda: db.delete_dataset(Name=dataset), "ResourceNotFoundException"))

    recipe = ctx.unique_name("sim2real-dbps-rc-")
    db.create_recipe(
        Name=recipe,
        Steps=[{"Action": {"Operation": "LOWER_CASE", "Parameters": {"sourceColumn": "city"}}}],
    )
    ctx.on_cleanup(
        _quiet_if_missing(
            lambda: db.delete_recipe_version(Name=recipe, RecipeVersion="LATEST_WORKING"),
            "ResourceNotFoundException",
        )
    )

    project = ctx.unique_name("sim2real-dbps-pj-")
    _after_role_settles(
        ctx,
        lambda: db.create_project(Name=project, DatasetName=dataset, RecipeName=recipe, RoleArn=role_arn),
    )
    ctx.on_cleanup(lambda: _drop_project(ctx, db, project))

    opened = _after_role_settles(ctx, lambda: db.start_project_session(Name=project))
    assert opened["Name"] == project, f"StartProjectSession named {opened['Name']!r}, not {project!r}"
    first_id = opened.get("ClientSessionId")
    assert isinstance(first_id, str) and _SESSION_ID.fullmatch(first_id), (
        f"the opening StartProjectSession returned a ClientSessionId of type {type(first_id).__name__}"
        " outside the modelled pattern"
    )

    held = db.describe_project(Name=project)
    holder = held.get("OpenedBy")
    assert holder, f"DescribeProject on a project with an open session reports no OpenedBy: {held!r}"
    opened_at = held.get("OpenDate")
    assert opened_at, f"DescribeProject on a project with an open session reports no OpenDate: {held!r}"

    def restart():
        return db.start_project_session(Name=project)

    got = _assert_conflict(restart, project, holder, "a second StartProjectSession on a held project")

    kept = db.describe_project(Name=project)
    assert (kept.get("OpenedBy"), kept.get("OpenDate")) == (holder, opened_at), (
        f"the refused start changed the held session: OpenedBy {kept.get('OpenedBy')!r}, "
        f"OpenDate {kept.get('OpenDate')!r}"
    )
    again = _assert_conflict(restart, project, holder, "a repeat StartProjectSession on the held project")
    assert again == got, "a repeat StartProjectSession on the held project was refused differently"

    taken = db.start_project_session(Name=project, AssumeControl=True)
    assert taken["Name"] == project, f"the takeover named {taken['Name']!r}"
    second_id = taken.get("ClientSessionId")
    assert isinstance(second_id, str) and _SESSION_ID.fullmatch(second_id), (
        f"the takeover returned a ClientSessionId of type {type(second_id).__name__}"
        " outside the modelled pattern"
    )
    assert second_id != first_id, "taking control did not hand out a new session id"

    after = db.describe_project(Name=project)
    assert after.get("OpenedBy") == holder, (
        f"after the takeover by the same caller DescribeProject reports OpenedBy {after.get('OpenedBy')!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
