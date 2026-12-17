"""list-projects-rejects-a-next-token-it-never-issued."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-projects-rejects-a-next-token-it-never-issued"
GROUP = "pagination"
SERVICES = ["databrew"]

_STEP = {"Action": {"Operation": "UPPER_CASE", "Parameters": {"sourceColumn": "city"}}}


def _tolerant(fn, *gone: str):
    """Cleanup that accepts only the resource's not-found codes and raises on the rest."""

    def _inner() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _inner


def _purge(s3, bucket: str) -> None:
    keys = [{"Key": o["Key"]} for o in s3.list_objects_v2(Bucket=bucket).get("Contents", [])]
    if keys:
        s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _await_role(fn):
    """Retry a create only while DataBrew cannot yet assume the role IAM just made."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            pending = (err.get("Code") == "AccessDeniedException"
                       or "trusted entity" in err.get("Message", ""))
            if not pending or attempt == 7:
                raise
            time.sleep(min(2 * 2 ** attempt, 20))
    raise AssertionError("role wait fell through")


def _refused(fn) -> tuple[str, str]:
    """(code, message) of a refused call; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"ListProjects accepted the token and answered {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListProjects pages one project at a time through an issued NextToken, and a full listing
    holds each created project once; a NextToken the service never issued is refused with
    ValidationException, and the issued token still continues the listing afterwards.

    Reference: https://docs.aws.amazon.com/databrew/latest/APIReference/API_ListProjects.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    db = ctx.client("databrew")

    bucket = ctx.unique_name("sim2real-dbtok-").lower()
    make = {"Bucket": bucket}
    # S3 refuses a us-east-1 LocationConstraint; every other Region needs one.
    if ctx.region != "us-east-1":
        make["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**make)
    ctx.on_cleanup(_tolerant(lambda: _purge(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="src/towns.csv", Body=b"city,people\noslo,7\nbern,4\n")

    role = ctx.unique_name("sim2real-dbtok-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "databrew.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_tolerant(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole answered an ARN of unexpected form: {role_arn!r}")
    iam.put_role_policy(
        RoleName=role, PolicyName="src-read",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
                           "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}],
        }),
    )
    ctx.on_cleanup(_tolerant(lambda: iam.delete_role_policy(RoleName=role, PolicyName="src-read"),
                             "NoSuchEntity"))

    dataset = ctx.unique_name("sim2real-dbtok-ds-")
    db.create_dataset(
        Name=dataset, Format="CSV",
        FormatOptions={"Csv": {"Delimiter": ",", "HeaderRow": True}},
        Input={"S3InputDefinition": {"Bucket": bucket, "Key": "src/towns.csv"}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_tolerant(lambda: db.delete_dataset(Name=dataset), "ResourceNotFoundException"))

    projects = set()
    for i in range(2):
        recipe = ctx.unique_name(f"sim2real-dbtok-rc{i}-")
        db.create_recipe(Name=recipe, Steps=[_STEP], Tags={"sim2real": CHECK})
        ctx.on_cleanup(_tolerant(
            lambda r=recipe: db.delete_recipe_version(Name=r, RecipeVersion="LATEST_WORKING"),
            "ResourceNotFoundException"))
        project = ctx.unique_name(f"sim2real-dbtok-prj{i}-")
        _await_role(lambda p=project, r=recipe: db.create_project(
            Name=p, DatasetName=dataset, RecipeName=r, RoleArn=role_arn,
            Tags={"sim2real": CHECK}))
        ctx.on_cleanup(_tolerant(lambda p=project: db.delete_project(Name=p),
                                 "ResourceNotFoundException"))
        projects.add(project)

    first = db.list_projects(MaxResults=1)
    issued = first.get("NextToken")
    assert len(first["Projects"]) == 1, f"the first page held {len(first['Projects'])} projects"
    assert isinstance(issued, str) and 1 <= len(issued) <= 2000, (
        f"a first page of 1 with 2 or more projects carried NextToken {issued!r}")
    second = db.list_projects(MaxResults=1, NextToken=issued)
    assert len(second["Projects"]) == 1, f"the issued token's page held {len(second['Projects'])}"

    forged = f"{ctx.unique_name('sim2real-unissued-')}-token"
    got = _refused(lambda: db.list_projects(MaxResults=1, NextToken=forged))
    assert got == ("ValidationException", f"Invalid next token: {forged}"), (
        f"ListProjects with a token it never issued gave {got!r}")

    again = db.list_projects(MaxResults=1, NextToken=issued)
    assert [p["Name"] for p in again["Projects"]] == [p["Name"] for p in second["Projects"]], (
        "after the refusal the issued token led to a different page")

    joined, token = [], None
    for _ in range(50):
        walk = {"MaxResults": 100}
        if token:
            walk["NextToken"] = token
        page = db.list_projects(**walk)
        assert len(page["Projects"]) <= 100, f"a page of 100 held {len(page['Projects'])} projects"
        joined.extend(page["Projects"])
        token = page.get("NextToken")
        if not token:
            break
    else:
        raise AssertionError("MaxResults=100 paging of ListProjects did not end within 50 pages")
    own = [p["Name"] for p in joined if p["Name"] in projects]
    assert sorted(own) == sorted(projects), (
        f"the joined pages hold {len(own)} entries for the 2 created projects "
        f"({len(set(own))} distinct)")
    for p in joined:
        if p["Name"] in projects:
            assert p["DatasetName"] == dataset, f"a listed project uses {p.get('DatasetName')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
