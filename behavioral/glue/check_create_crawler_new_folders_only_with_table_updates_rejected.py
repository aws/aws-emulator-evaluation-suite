"""create-crawler-new-folders-only-with-table-updates-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-crawler-new-folders-only-with-table-updates-rejected"
GROUP = "crawler"
SERVICES = ["glue"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, it returned {result!r}")


def _landing_bucket(ctx) -> str:
    """An empty bucket of the check's own for the crawler to target."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-crwinc-")
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _reader_role(ctx, bucket: str, database: str) -> str:
    """A Glue-assumable role that may read the bucket and add tables to one database."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-crwinc-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    catalog = f"arn:aws:glue:{ctx.region}:{ctx.account}"
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow",
             "Action": ["glue:GetDatabase", "glue:GetTable", "glue:CreateTable",
                        "glue:BatchCreatePartition"],
             "Resource": [f"{catalog}:catalog", f"{catalog}:database/{database}",
                          f"{catalog}:table/{database}/*"]},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="read", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="read"), "NoSuchEntity")
    )
    return role["Role"]["Arn"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An incremental crawler (CRAWL_NEW_FOLDERS_ONLY) that would update tables in the database is
    refused and not created; the same crawler that only logs schema changes is created.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/incremental-crawls.html
    """
    glue = ctx.client("glue")
    bucket = _landing_bucket(ctx)
    database = ctx.unique_name("sim2real_crwinc_db_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException")
    )
    role_arn = _reader_role(ctx, bucket, database)

    control = ctx.unique_name("sim2real-crwinc-log-")
    name = ctx.unique_name("sim2real-crwinc-upd-")
    target = {"S3Targets": [{"Path": f"s3://{bucket}/events/"}]}
    incremental = {"RecrawlBehavior": "CRAWL_NEW_FOLDERS_ONLY"}
    log_only = {"UpdateBehavior": "LOG", "DeleteBehavior": "LOG"}

    # Legal neighbour first, retried while the new role becomes assumable by Glue.
    for attempt in range(8):
        try:
            glue.create_crawler(Name=control, Role=role_arn, DatabaseName=database, Targets=target,
                                RecrawlPolicy=incremental, SchemaChangePolicy=log_only,
                                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(_teardown(lambda: glue.delete_crawler(Name=control), "EntityNotFoundException"))
    made = glue.get_crawler(Name=control)["Crawler"]
    assert (made["RecrawlPolicy"], made["SchemaChangePolicy"]) == (incremental, log_only), (
        f"the LOG-only incremental crawler reads back RecrawlPolicy={made['RecrawlPolicy']!r} "
        f"SchemaChangePolicy={made['SchemaChangePolicy']!r}"
    )

    # Registered before the call: a target that wrongly accepts it still has it deleted.
    ctx.on_cleanup(_teardown(lambda: glue.delete_crawler(Name=name), "EntityNotFoundException"))
    got = _refusal(lambda: glue.create_crawler(
        Name=name, Role=role_arn, DatabaseName=database, Targets=target,
        RecrawlPolicy=incremental,
        SchemaChangePolicy={"UpdateBehavior": "UPDATE_IN_DATABASE", "DeleteBehavior": "LOG"},
        Tags={"sim2real": CHECK},
    ))
    expected = (
        "InvalidInputException",
        'The SchemaChangePolicy for "Crawl new folders only" Amazon S3 target can have only '
        "LOG DeleteBehavior value and LOG UpdateBehavior value.",
    )
    assert got == expected, (
        f"CreateCrawler with UPDATE_IN_DATABASE answered {got!r}"
    )

    absent = _refusal(lambda: glue.get_crawler(Name=name))
    assert absent == ("EntityNotFoundException", f"Crawler entry with name {name} does not exist"), (
        f"after the refused create GetCrawler answered {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
