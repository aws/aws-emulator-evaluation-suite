"""update-recipe-job-on-profile-job-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-recipe-job-on-profile-job-rejected"
GROUP = "job-types"
SERVICES = ["databrew"]

_STOCK = "sku,qty\nA-1,4\nB-2,9\nC-3,1\n"
_IO_POLICY = "stock-bucket-io"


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
    """UpdateRecipeJob refuses a job that is a profile job, and the profile job keeps the
    settings and output location UpdateProfileJob gave it.

    Reference: https://docs.aws.amazon.com/databrew/latest/APIReference/API_UpdateRecipeJob.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    brew = ctx.client("databrew")

    bucket = ctx.unique_name("sim2real-brew-pj-").lower()
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda: _empty_and_drop(s3, bucket))
    s3.put_object(Bucket=bucket, Key="in/stock.csv", Body=_STOCK.encode())

    role_arn = _brew_role(ctx, iam, bucket)

    dataset = ctx.unique_name("sim2real-brew-pj-ds-")
    brew.create_dataset(
        Name=dataset,
        Format="CSV",
        FormatOptions={"Csv": {"Delimiter": ",", "HeaderRow": True}},
        Input={"S3InputDefinition": {"Bucket": bucket, "Key": "in/stock.csv"}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: brew.delete_dataset(Name=dataset),
                             "ResourceNotFoundException"))

    job = ctx.unique_name("sim2real-brew-pj-job-")
    _once_role_usable(lambda: brew.create_profile_job(
        Name=job,
        DatasetName=dataset,
        RoleArn=role_arn,
        OutputLocation={"Bucket": bucket, "Key": "profile/"},
        LogSubscription="DISABLE",
        Timeout=30,
        MaxRetries=0,
        Tags={"sim2real": CHECK},
    ))
    ctx.on_cleanup(_teardown(lambda: brew.delete_job(Name=job), "ResourceNotFoundException"))

    recipe = ctx.unique_name("sim2real-brew-pj-rcp-")
    brew.create_recipe(
        Name=recipe,
        Steps=[{"Action": {"Operation": "LOWER_CASE", "Parameters": {"sourceColumn": "sku"}}}],
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _remove_recipe(brew, recipe))
    brew.publish_recipe(Name=recipe)

    recipe_job = ctx.unique_name("sim2real-brew-pj-rjob-")
    brew.create_recipe_job(
        Name=recipe_job,
        DatasetName=dataset,
        RecipeReference={"Name": recipe, "RecipeVersion": "1.0"},
        RoleArn=role_arn,
        Outputs=[{"Location": {"Bucket": bucket, "Key": "lowered/"}, "Format": "CSV"}],
        LogSubscription="DISABLE",
        Timeout=30,
        MaxRetries=0,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: brew.delete_job(Name=recipe_job),
                             "ResourceNotFoundException"))

    # Legal neighbour: the same UpdateRecipeJob request succeeds on a job that is a recipe job.
    accepted = brew.update_recipe_job(
        Name=recipe_job, RoleArn=role_arn, Timeout=90, MaxRetries=2,
        Outputs=[{"Location": {"Bucket": bucket, "Key": "recipe-out/"}, "Format": "CSV"}],
    )
    assert accepted.get("Name") == recipe_job, (
        f"UpdateRecipeJob on a recipe job answered Name {accepted.get('Name')!r}"
    )
    rj = brew.describe_job(Name=recipe_job)
    assert (rj.get("Type"), rj.get("Timeout"), rj.get("MaxRetries")) == ("RECIPE", 90, 2), (
        f"after UpdateRecipeJob the recipe job reads Type/Timeout/MaxRetries "
        f"{(rj.get('Type'), rj.get('Timeout'), rj.get('MaxRetries'))!r}, expected ('RECIPE', 90, 2)"
    )
    rj_keys = [o.get("Location", {}).get("Key") for o in rj.get("Outputs") or []]
    assert rj_keys == ["recipe-out/"], f"UpdateRecipeJob left recipe-job output keys {rj_keys!r}"

    # Positive control: the profile-job API accepts new settings for this job.
    updated = brew.update_profile_job(
        Name=job, RoleArn=role_arn, OutputLocation={"Bucket": bucket, "Key": "profile-v2/"},
        LogSubscription="DISABLE", Timeout=45, MaxRetries=1,
    )
    assert updated.get("Name") == job, f"UpdateProfileJob answered Name {updated.get('Name')!r}"
    before = brew.describe_job(Name=job)
    assert before.get("Type") == "PROFILE", f"job Type is {before.get('Type')!r}, not PROFILE"
    assert (before.get("Timeout"), before.get("MaxRetries")) == (45, 1), (
        f"UpdateProfileJob left Timeout/MaxRetries at "
        f"{(before.get('Timeout'), before.get('MaxRetries'))!r}, expected (45, 1)"
    )
    keys = [o.get("Location", {}).get("Key") for o in before.get("Outputs") or []]
    assert keys == ["profile-v2/"], f"UpdateProfileJob left output keys {keys!r}, not profile-v2/"

    got = _refusal(lambda: brew.update_recipe_job(
        Name=job, RoleArn=role_arn, Timeout=90, MaxRetries=2,
        Outputs=[{"Location": {"Bucket": bucket, "Key": "recipe-out/"}, "Format": "CSV"}],
    ))
    assert got == (
        "ValidationException", "Updates to a recipe job can't be applied to a profile job."
    ), f"UpdateRecipeJob on a profile job answered {got!r}"

    after = brew.describe_job(Name=job)
    assert after.get("Type") == "PROFILE", f"after the refusal the job Type is {after.get('Type')!r}"
    assert (after.get("Timeout"), after.get("MaxRetries")) == (45, 1), (
        f"the refused update changed Timeout/MaxRetries to "
        f"{(after.get('Timeout'), after.get('MaxRetries'))!r}"
    )
    kept = [o.get("Location", {}).get("Key") for o in after.get("Outputs") or []]
    assert kept == ["profile-v2/"], f"after the refused update the output keys are {kept!r}"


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
    name = ctx.unique_name("sim2real-brew-pj-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "databrew.amazonaws.com"},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole answered an ARN that is not this account's role of the sent name: {arn!r}"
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


def _remove_recipe(brew, name):
    """Removes the published 1.0 version, then the working copy it was published from."""
    for version in ("1.0", "LATEST_WORKING"):
        try:
            brew.delete_recipe_version(Name=name, RecipeVersion=version)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
