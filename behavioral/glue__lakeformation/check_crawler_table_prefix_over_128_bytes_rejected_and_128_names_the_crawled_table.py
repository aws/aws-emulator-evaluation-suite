"""crawler-table-prefix-over-128-bytes-rejected-and-128-names-the-crawled-table."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "crawler-table-prefix-over-128-bytes-rejected-and-128-names-the-crawled-table"
GROUP = "lf-crawler-table-prefix"
SERVICES = ["glue", "lakeformation"]

_LIMIT = 128
_CSV = b"sku,qty\nA-1,3\nB-2,5\nC-3,8\n"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes mean it is already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _refused(fn) -> tuple[str, str]:
    """(code, message) of a call that must fail; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _until_accepted(fn, codes: tuple[str, ...], what: str):
    """``fn()`` retried on ``codes`` while a new role propagates; at most 10 tries."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise AssertionError(f"{what} kept failing: {exc.response['Error']!r}") from exc
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _drop_crawler_stream(logs, crawler: str) -> None:
    """Delete the log stream a crawl writes under the shared crawler log group."""
    try:
        logs.delete_log_stream(logGroupName="/aws-glue/crawlers", logStreamName=crawler)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _as_role(ctx, role_arn: str) -> dict:
    """Temporary credentials of ``role_arn``, retried while its trust policy propagates."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="crawl-owner")["Credentials"]
            return {"aws_access_key_id": got["AccessKeyId"],
                    "aws_secret_access_key": got["SecretAccessKey"],
                    "aws_session_token": got["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _crawl_to_end(glue, name: str, budget_s: float) -> dict:
    """Poll the crawler until it is READY again with a finished last crawl."""
    deadline = time.monotonic() + budget_s
    while True:
        crawler = glue.get_crawler(Name=name)["Crawler"]
        last = crawler.get("LastCrawl", {})
        if crawler["State"] == "READY" and last.get("Status") in ("SUCCEEDED", "FAILED",
                                                                   "CANCELLED"):
            return crawler
        if time.monotonic() > deadline:
            raise AssertionError(f"the crawl did not finish in {budget_s:.0f}s: "
                                 f"state {crawler['State']!r}, last crawl {last!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateCrawler refuses a 129-byte TablePrefix and keeps the crawler unchanged; at 128 bytes
    the crawl names its table from the prefix, cut to 128 characters, and Lake Formation grants
    that table to the crawler role that created it, with no IAM_ALLOWED_PRINCIPALS grant.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-crawler-crawling.html
    """
    glue, lf = ctx.client("glue"), ctx.client("lakeformation")
    s3, iam, logs = ctx.client("s3"), ctx.client("iam"), ctx.client("logs")

    bucket = ctx.unique_name("sim2real-xsvc-crtp-").lower()
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="landing/stock/part-0.csv", Body=_CSV)

    db = ctx.unique_name("sim2real_xsvc_crtp_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": db, "CreateTableDefaultPermissions": []},
                         Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))

    role = ctx.unique_name("sim2real-xsvc-crtp-")
    # The check reads the crawled table as the role that created it.
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
        "Action": "sts:AssumeRole"}, {
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role}", (
        f"CreateRole returned an ARN of an unexpected form: {role_arn!r}")
    iam.put_role_policy(RoleName=role, PolicyName="crawl", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow",
             "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetTables",
                        "glue:CreateTable", "glue:UpdateTable", "glue:GetPartition",
                        "glue:GetPartitions", "glue:BatchGetPartition",
                        "glue:BatchCreatePartition", "glue:CreatePartition",
                        "glue:UpdatePartition", "glue:BatchUpdatePartition",
                        "lakeformation:GetDataAccess", "lakeformation:ListPermissions"],
             "Resource": "*"},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws-glue/*"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="crawl"),
                             "NoSuchEntity"))

    # The crawler writes into the database through a Lake Formation grant, not account defaults.
    _until_accepted(lambda: lf.grant_permissions(
        Principal={"DataLakePrincipalIdentifier": role_arn},
        Resource={"Database": {"CatalogId": ctx.account, "Name": db}},
        Permissions=["CREATE_TABLE", "DESCRIBE"]), ("InvalidInputException",),
        "the database grant to the new role")

    crawler = ctx.unique_name("sim2real-xsvc-crtp-")
    _until_accepted(lambda: glue.create_crawler(
        Name=crawler, Role=role_arn, DatabaseName=db,
        Targets={"S3Targets": [{"Path": f"s3://{bucket}/landing/stock/"}]},
        Tags={"sim2real": CHECK}), ("InvalidInputException",), "CreateCrawler on the new role")
    ctx.on_cleanup(lambda: _drop_crawler_stream(logs, crawler))
    ctx.on_cleanup(_teardown(lambda: glue.delete_crawler(Name=crawler),
                             "EntityNotFoundException"))

    over = "k" * (_LIMIT + 1)
    code, message = _refused(lambda: glue.update_crawler(Name=crawler, TablePrefix=over))
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'tablePrefix' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_LIMIT}"), (
        f"a {_LIMIT + 1}-byte TablePrefix was answered {code!r}: {message!r}")
    kept = glue.get_crawler(Name=crawler)["Crawler"]
    assert kept.get("TablePrefix", "") == "", (
        f"the refused update still set TablePrefix of {len(kept.get('TablePrefix', ''))} bytes")

    prefix = ("abcdefghij" * 13)[:_LIMIT]
    glue.update_crawler(Name=crawler, TablePrefix=prefix)
    stored = glue.get_crawler(Name=crawler)["Crawler"].get("TablePrefix")
    assert stored == prefix, (
        f"a {_LIMIT}-byte TablePrefix reads back as {len(stored or '')} bytes")

    _until_accepted(lambda: glue.start_crawler(Name=crawler), ("CrawlerRunningException",),
                    "StartCrawler")
    left = ctx.time_left()
    left = 600.0 if left is None else left
    done = _crawl_to_end(glue, crawler, max(60.0, min(480.0, left - 90.0)))
    assert done["LastCrawl"]["Status"] == "SUCCEEDED", (
        f"the crawl ended {done['LastCrawl']['Status']!r}: {done['LastCrawl'].get('ErrorMessage')!r}")

    owner = _as_role(ctx, role_arn)
    o_glue = ctx.client("glue", creds=owner)
    o_lf = ctx.client("lakeformation", creds=owner)
    tables = []
    for page in o_glue.get_paginator("get_tables").paginate(DatabaseName=db):
        tables.extend(page["TableList"])
    names = sorted(t["Name"] for t in tables)
    # Prefix plus folder runs past 128 characters, so the crawler shortens the name to 128,
    # ending in three dots.
    expected = f"{prefix}stock"[:_LIMIT - 3] + "..."
    assert names == [expected], (
        f"the crawl created tables {[(len(n), n[100:]) for n in names]!r} (length, from 100), "
        f"expected one of {_LIMIT} characters ending {expected[100:]!r}")
    columns = [(c["Name"], c["Type"]) for c in tables[0]["StorageDescriptor"]["Columns"]]
    assert columns == [("sku", "string"), ("qty", "bigint")], (
        f"the crawled table has columns {columns!r}")

    holders: dict = {}
    kwargs = {"Resource": {"Table": {"CatalogId": ctx.account, "DatabaseName": db,
                                     "Name": names[0]}}}
    while True:
        page = o_lf.list_permissions(**kwargs)
        for row in page["PrincipalResourcePermissions"]:
            pid = row["Principal"]["DataLakePrincipalIdentifier"]
            holders.setdefault(pid, set()).update(row["Permissions"])
        if not page.get("NextToken"):
            break
        kwargs["NextToken"] = page["NextToken"]
    assert "IAM_ALLOWED_PRINCIPALS" not in holders, (
        f"the crawled table carries an IAM_ALLOWED_PRINCIPALS grant: {sorted(holders)!r}")
    assert "ALL" in holders.get(role_arn, set()), (
        f"the crawler role holds {sorted(holders.get(role_arn, []))!r} on the table it created")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
