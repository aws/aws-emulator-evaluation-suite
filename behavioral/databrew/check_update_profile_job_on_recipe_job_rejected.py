"""update-profile-job-on-recipe-job-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-profile-job-on-recipe-job-rejected"
GROUP = "job-types"
SERVICES = ["databrew"]

_ORDERS = "order,city\n101,lisbon\n102,porto\n"
_IO_POLICY = "orders-bucket-io"


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateProfileJob refuses a job that is a recipe job, and the recipe job keeps the outputs
    and limits UpdateRecipeJob gave it.

    Reference: https://docs.aws.amazon.com/databrew/latest/APIReference/API_UpdateProfileJob.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    brew = ctx.client("databrew")

    bucket = ctx.unique_name("sim2real-brew-rj-").lower()
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda: _empty_and_drop(s3, bucket))
    s3.put_object(Bucket=bucket, Key="in/orders.csv", Body=_ORDERS.encode())

    role_arn = _brew_role(ctx, iam, bucket)

    dataset = ctx.unique_name("sim2real-brew-rj-ds-")
    brew.create_dataset(
        Name=dataset,
        Format="CSV",
        FormatOptions={"Csv": {"Delimiter": ",", "HeaderRow": True}},
        Input={"S3InputDefinition": {"Bucket": bucket, "Key": "in/orders.csv"}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: brew.delete_dataset(Name=dataset),
                             "ResourceNotFoundException"))

    recipe = ctx.unique_name("sim2real-brew-rj-rcp-")
    brew.create_recipe(
        Name=recipe,
        Steps=[{"Action": {"Operation": "UPPER_CASE", "Parameters": {"sourceColumn": "city"}}}],
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _drop_recipe(brew, recipe))
    brew.publish_recipe(Name=recipe)

    job = ctx.unique_name("sim2real-brew-rj-job-")
    _once_role_usable(lambda: brew.create_recipe_job(
        Name=job,
        DatasetName=dataset,
        RecipeReference={"Name": recipe, "RecipeVersion": "1.0"},
        RoleArn=role_arn,
        Outputs=[{"Location": {"Bucket": bucket, "Key": "clean/"}, "Format": "CSV"}],
        LogSubscription="DISABLE",
        Timeout=30,
        MaxRetries=0,
        Tags={"sim2real": CHECK},
    ))
    ctx.on_cleanup(_teardown(lambda: brew.delete_job(Name=job), "ResourceNotFoundException"))

    profile_job = ctx.unique_name("sim2real-brew-rj-pjob-")
    brew.create_profile_job(
        Name=profile_job,
        DatasetName=dataset,
        RoleArn=role_arn,
        OutputLocation={"Bucket": bucket, "Key": "stats/"},
        LogSubscription="DISABLE",
        Timeout=30,
        MaxRetries=0,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: brew.delete_job(Name=profile_job),
                             "ResourceNotFoundException"))

    # Legal neighbour: the identical UpdateProfileJob request is accepted on a profile job.
    took = brew.update_profile_job(
        Name=profile_job, RoleArn=role_arn, Timeout=90, MaxRetries=2,
        OutputLocation={"Bucket": bucket, "Key": "profile-out/"},
    )
    assert took.get("Name") == profile_job, (
        f"UpdateProfileJob on a profile job answered Name {took.get('Name')!r}"
    )
    pj = brew.describe_job(Name=profile_job)
    assert (pj.get("Type"), pj.get("Timeout"), pj.get("MaxRetries")) == ("PROFILE", 90, 2), (
        f"after UpdateProfileJob the profile job reads Type/Timeout/MaxRetries "
        f"{(pj.get('Type'), pj.get('Timeout'), pj.get('MaxRetries'))!r}, "
        f"expected ('PROFILE', 90, 2)"
    )
    pj_keys = [o.get("Location", {}).get("Key") for o in pj.get("Outputs") or []]
    assert pj_keys == ["profile-out/"], f"UpdateProfileJob left profile-job output keys {pj_keys!r}"

    # Positive control: the recipe-job API accepts new outputs and limits for this job.
    updated = brew.update_recipe_job(
        Name=job, RoleArn=role_arn, LogSubscription="DISABLE", Timeout=45, MaxRetries=1,
        Outputs=[{"Location": {"Bucket": bucket, "Key": "clean-v2/"}, "Format": "CSV"}],
    )
    assert updated.get("Name") == job, f"UpdateRecipeJob answered Name {updated.get('Name')!r}"
    before = brew.describe_job(Name=job)
    assert before.get("Type") == "RECIPE", f"job Type is {before.get('Type')!r}, not RECIPE"
    assert (before.get("Timeout"), before.get("MaxRetries")) == (45, 1), (
        f"UpdateRecipeJob left Timeout/MaxRetries at "
        f"{(before.get('Timeout'), before.get('MaxRetries'))!r}, expected (45, 1)"
    )
    keys = [o.get("Location", {}).get("Key") for o in before.get("Outputs") or []]
    assert keys == ["clean-v2/"], f"UpdateRecipeJob left output keys {keys!r}, expected clean-v2/"

    got = _refusal(lambda: brew.update_profile_job(
        Name=job, RoleArn=role_arn, Timeout=90, MaxRetries=2,
        OutputLocation={"Bucket": bucket, "Key": "profile-out/"},
    ))
    assert got == (
        "ValidationException", "Updates to a profile job can't be applied to a recipe job."
    ), f"UpdateProfileJob on a recipe job answered {got!r}"

    after = brew.describe_job(Name=job)
    assert after.get("Type") == "RECIPE", f"after the refusal the job Type is {after.get('Type')!r}"
    assert (after.get("Timeout"), after.get("MaxRetries")) == (45, 1), (
        f"the refused update changed Timeout/MaxRetries to "
        f"{(after.get('Timeout'), after.get('MaxRetries'))!r}"
    )
    kept = [o.get("Location", {}).get("Key") for o in after.get("Outputs") or []]
    assert kept == ["clean-v2/"], f"after the refused update the output keys are {kept!r}"
    ref = after.get("RecipeReference") or {}
    assert (ref.get("Name"), ref.get("RecipeVersion")) == (recipe, "1.0"), (
        f"the refused update changed the recipe reference to {ref!r}"
    )


def _teardown(undo, *not_found):
    """A cleanup that returns only on the resource's own not-found codes and raises otherwise."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _empty_and_drop(s3, bucket):
    """Deletes every object in the bucket, then the bucket."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _brew_role(ctx, iam, bucket):
    """A role DataBrew can assume, allowed to read and write only this check's bucket."""
    name = ctx.unique_name("sim2real-brew-rj-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "databrew.amazonaws.com"},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned {arn!r}, not the ARN of the role it was asked to create here"
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket",
                   "s3:GetBucketLocation"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
    }]}
    iam.put_role_policy(RoleName=name, PolicyName=_IO_POLICY, PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=_IO_POLICY), "NoSuchEntity"))
    return arn


def _once_role_usable(create, attempts=10):
    """Retries a job create while the new role's trust and S3 grant propagate, with backoff."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            return create()
        except ClientError as exc:
            err = exc.response["Error"]
            waiting = (
                "not a trusted entity" in err.get("Message", "")
                or err["Code"] == "AccessDeniedException"
            )
            if attempt == attempts - 1 or not waiting:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _drop_recipe(brew, name):
    """Deletes the published version first; the working copy goes once no published one is left."""
    for version in ("1.0", "LATEST_WORKING"):
        try:
            brew.delete_recipe_version(Name=name, RecipeVersion=version)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
