"""start-project-session-on-deleted-project-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-project-session-on-deleted-project-rejected"
GROUP = "project-sessions"
SERVICES = ["databrew"]

_ROWS = "plant,height_cm\nfern,40\nmoss,3\n"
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
    name = ctx.unique_name("sim2real-dbpd-")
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
    name = ctx.unique_name("sim2real-dbpd-role-")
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
    """StartProjectSession opens a session on a live project, and once that project is deleted the
    same call is refused with ResourceNotFoundException naming the project.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    db = ctx.client("databrew")

    bucket = _source_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="plants.csv", Body=_ROWS.encode())
    role_arn = _project_role(ctx, iam, bucket)

    dataset = ctx.unique_name("sim2real-dbpd-ds-")
    db.create_dataset(
        Name=dataset, Format="CSV", Input={"S3InputDefinition": {"Bucket": bucket, "Key": "plants.csv"}}
    )
    ctx.on_cleanup(_quiet_if_missing(lambda: db.delete_dataset(Name=dataset), "ResourceNotFoundException"))

    recipe = ctx.unique_name("sim2real-dbpd-rc-")
    db.create_recipe(
        Name=recipe,
        Steps=[{"Action": {"Operation": "UPPER_CASE", "Parameters": {"sourceColumn": "plant"}}}],
    )
    ctx.on_cleanup(
        _quiet_if_missing(
            lambda: db.delete_recipe_version(Name=recipe, RecipeVersion="LATEST_WORKING"),
            "ResourceNotFoundException",
        )
    )

    project = ctx.unique_name("sim2real-dbpd-pj-")
    _after_role_settles(
        ctx,
        lambda: db.create_project(Name=project, DatasetName=dataset, RecipeName=recipe, RoleArn=role_arn),
    )
    ctx.on_cleanup(lambda: _drop_project(ctx, db, project))

    opened = _after_role_settles(ctx, lambda: db.start_project_session(Name=project))
    assert opened["Name"] == project, f"StartProjectSession on the live project named {opened['Name']!r}"
    session_id = opened.get("ClientSessionId")
    assert isinstance(session_id, str) and _SESSION_ID.fullmatch(session_id), (
        f"the live project's ClientSessionId is a {type(session_id).__name__} outside the modelled pattern"
    )

    _drop_project(ctx, db, project)

    code, message = _refusal(lambda: db.start_project_session(Name=project, AssumeControl=True))
    assert code == "ResourceNotFoundException", (
        f"StartProjectSession on the deleted project answered {code!r}"
    )
    assert message.startswith("The project ") and message.endswith(" wasn't found"), (
        f"StartProjectSession on the deleted project answered message {message!r}"
    )
    assert project in message, f"the not-found message does not name the deleted project: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
