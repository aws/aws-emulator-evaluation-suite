"""session-action-on-closed-project-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-action-on-closed-project-rejected"
GROUP = "project-sessions"
SERVICES = ["databrew"]

_CITIES = "city,temp_c\noslo,4\nlima,19\ncairo,31\n"
_SOURCE_KEY = "landing/cities.csv"
_UPPER = {"Action": {"Operation": "UPPER_CASE", "Parameters": {"sourceColumn": "city"}}}
_LOWER = {"Action": {"Operation": "LOWER_CASE", "Parameters": {"sourceColumn": "city"}}}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _empty_and_delete(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _create_after_role_propagates(fn):
    """A new role's trust and policy reach DataBrew seconds after IAM accepts them; retry only
    the two refusals that propagation causes, a bounded number of times."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = (
                "is not a trusted entity" in err.get("Message", "")
                or err.get("Code") == "AccessDeniedException"
            )
            if not propagating or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _working_steps(db, recipe):
    return db.describe_recipe(Name=recipe, RecipeVersion="LATEST_WORKING")["Steps"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On a project whose session was never opened, SendProjectSessionAction is refused with
    ConflictException saying the project was closed, unlike NotFound for a missing project, and
    the recipe keeps its steps. Only the refusals are graded: no session is opened.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    db = ctx.client("databrew")

    bucket = ctx.unique_name("sim2real-behav-dbclosed-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=_CITIES.encode())

    role = ctx.unique_name("sim2real-behav-dbclosed-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "databrew.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    read_policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-landing",
                        PolicyDocument=json.dumps(read_policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-landing"),
        "NoSuchEntity"))

    dataset = ctx.unique_name("sim2real-behav-dbclosed-ds-")
    db.create_dataset(
        Name=dataset,
        Format="CSV",
        FormatOptions={"Csv": {"Delimiter": ",", "HeaderRow": True}},
        Input={"S3InputDefinition": {"Bucket": bucket, "Key": _SOURCE_KEY}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: db.delete_dataset(Name=dataset), "ResourceNotFoundException"))

    recipe = ctx.unique_name("sim2real-behav-dbclosed-rc-")
    db.create_recipe(Name=recipe, Steps=[_UPPER], Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: db.delete_recipe_version(Name=recipe, RecipeVersion="LATEST_WORKING"),
        "ResourceNotFoundException"))

    project = ctx.unique_name("sim2real-behav-dbclosed-prj-")
    _create_after_role_propagates(lambda: db.create_project(
        Name=project, DatasetName=dataset, RecipeName=recipe, RoleArn=role_arn,
        Tags={"sim2real": CHECK},
    ))
    ctx.on_cleanup(_teardown(lambda: db.delete_project(Name=project), "ResourceNotFoundException"))

    described = db.describe_project(Name=project)
    assert described["RecipeName"] == recipe, f"project recipe is {described.get('RecipeName')!r}"
    assert "SessionStatus" not in described, (
        f"a project nobody opened reports SessionStatus {described.get('SessionStatus')!r}"
    )

    code, message = _refusal(lambda: db.send_project_session_action(
        Name=project, ClientSessionId="c0ffee42", RecipeStep=_LOWER))
    assert code == "ConflictException", f"an action on a closed project gave {code!r}"
    assert message.startswith("The project ") and message.endswith(" was closed."), (
        f"unexpected message: {message!r}"
    )
    assert project in message, f"the message does not name the project: {message!r}"

    steps = _working_steps(db, recipe)
    assert steps == [_UPPER], f"the refused action changed the recipe's working steps: {steps!r}"

    missing = ctx.unique_name("sim2real-behav-dbclosed-none-")
    code, message = _refusal(lambda: db.send_project_session_action(
        Name=missing, ClientSessionId="c0ffee42", RecipeStep=_LOWER))
    assert code == "ResourceNotFoundException", f"an action on a missing project gave {code!r}"
    assert message.startswith("The project ") and message.endswith(" wasn't found."), (
        f"unexpected message: {message!r}"
    )
    assert missing in message, f"the message does not name the missing project: {message!r}"

    # The refused step is valid for this recipe: UpdateRecipe accepts it and the working version
    # then holds it, so the step itself is not what the session action was refused for.
    db.update_recipe(Name=recipe, Steps=[_UPPER, _LOWER])
    steps = _working_steps(db, recipe)
    assert steps == [_UPPER, _LOWER], f"UpdateRecipe left the working steps as {steps!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
