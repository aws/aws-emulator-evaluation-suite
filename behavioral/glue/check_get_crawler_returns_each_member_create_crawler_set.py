"""get-crawler-returns-each-member-create-crawler-set."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-crawler-returns-each-member-create-crawler-set"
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


def _source_bucket(ctx) -> str:
    """A bucket with one CSV object under the prefix the crawler targets."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-crwmem-")
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="orders/part-0.csv", Body=b"id,total\n1,9.5\n2,3.0\n")
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_object(Bucket=bucket, Key="orders/part-0.csv"), "NoSuchBucket")
    )
    return bucket


def _crawler_role(ctx, bucket: str, database: str) -> tuple[str, str]:
    """A role Glue may assume that can read the prefix and write tables into one database."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-crwmem-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    catalog = f"arn:aws:glue:{ctx.region}:{ctx.account}"
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/orders/*"]},
            {"Effect": "Allow",
             "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetTables",
                        "glue:CreateTable", "glue:UpdateTable", "glue:BatchGetPartition",
                        "glue:BatchCreatePartition"],
             "Resource": [f"{catalog}:catalog", f"{catalog}:database/{database}",
                          f"{catalog}:table/{database}/*"]},
            # GetSecurityConfiguration takes no resource-level ARN.
            {"Effect": "Allow", "Action": "glue:GetSecurityConfiguration", "Resource": "*"},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws-glue/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="crawl", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="crawl"), "NoSuchEntity")
    )
    return role["Role"]["Arn"], role["Role"]["RoleName"]


def _create_crawler(glue, spec: dict) -> None:
    """CreateCrawler, retried while the new role propagates to Glue."""
    for attempt in range(8):
        try:
            glue.create_crawler(Tags={"sim2real": CHECK}, **spec)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))


def _subset(sent, got) -> bool:
    """True when every value ``sent`` set is in ``got``; a member left unset may be defaulted."""
    if isinstance(sent, dict):
        return isinstance(got, dict) and all(k in got and _subset(v, got[k]) for k, v in sent.items())
    if isinstance(sent, list):
        return isinstance(got, list) and len(sent) == len(got) and all(
            _subset(s, g) for s, g in zip(sent, got))
    return sent == got


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetCrawler returns each member CreateCrawler set with the value it was given, a role given
    by ARN as its name, and the schedule it was created with leaves it SCHEDULED, not running.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_CreateCrawler.html
    """
    glue = ctx.client("glue")
    bucket = _source_bucket(ctx)

    database = ctx.unique_name("sim2real_crwmem_db_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException")
    )
    role_arn, role_name = _crawler_role(ctx, bucket, database)

    classifier = ctx.unique_name("sim2real-crwmem-csv-")
    glue.create_classifier(CsvClassifier={
        "Name": classifier, "Delimiter": ",", "ContainsHeader": "PRESENT", "Header": ["id", "total"],
    })
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_classifier(Name=classifier), "EntityNotFoundException")
    )

    security = ctx.unique_name("sim2real-crwmem-sec-")
    glue.create_security_configuration(Name=security, EncryptionConfiguration={
        "S3Encryption": [{"S3EncryptionMode": "SSE-S3"}],
        "CloudWatchEncryption": {"CloudWatchEncryptionMode": "DISABLED"},
        "JobBookmarksEncryption": {"JobBookmarksEncryptionMode": "DISABLED"},
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_security_configuration(Name=security),
                             "EntityNotFoundException"))

    name = ctx.unique_name("sim2real-crwmem-")
    configuration = {
        "Version": 1.0,
        "Grouping": {"TableGroupingPolicy": "CombineCompatibleSchemas"},
        "CrawlerOutput": {"Partitions": {"AddOrUpdateBehavior": "InheritFromTable"}},
    }
    spec = {
        "Name": name,
        "Role": role_arn,
        "DatabaseName": database,
        "Description": "orders landing prefix",
        "Targets": {"S3Targets": [{"Path": f"s3://{bucket}/orders/",
                                   "Exclusions": ["**.tmp", "_staging/**"], "SampleSize": 3}]},
        # A leap-day cron, so the schedule exists without the crawler running during the check.
        "Schedule": "cron(45 4 29 2 ? *)",
        "Classifiers": [classifier],
        "TablePrefix": "landing_",
        "SchemaChangePolicy": {"UpdateBehavior": "LOG", "DeleteBehavior": "LOG"},
        "RecrawlPolicy": {"RecrawlBehavior": "CRAWL_NEW_FOLDERS_ONLY"},
        "LineageConfiguration": {"CrawlerLineageSettings": "ENABLE"},
        "LakeFormationConfiguration": {"UseLakeFormationCredentials": False},
        "Configuration": json.dumps(configuration),
        "CrawlerSecurityConfiguration": security,
        "CatalogId": ctx.account,
    }
    _create_crawler(glue, spec)
    ctx.on_cleanup(_teardown(lambda: glue.delete_crawler(Name=name), "EntityNotFoundException"))

    got = glue.get_crawler(Name=name)["Crawler"]
    # A role passed by ARN reads back as the role's name.
    assert got.get("Role") == role_name, (
        f"GetCrawler Role read back {got.get('Role')!r}; expected the name of the role passed by ARN"
    )
    plain = ("Name", "DatabaseName", "Description", "Classifiers", "TablePrefix",
             "SchemaChangePolicy", "RecrawlPolicy", "LineageConfiguration",
             "LakeFormationConfiguration", "CrawlerSecurityConfiguration", "Targets", "CatalogId")
    for member in plain:
        assert _subset(spec[member], got.get(member)), (
            f"GetCrawler {member} read back {got.get(member)!r}, created with {spec[member]!r}"
        )
    assert json.loads(got["Configuration"]) == configuration, (
        f"GetCrawler Configuration read back {got['Configuration']!r}, "
        f"created with {spec['Configuration']!r}"
    )
    assert got["Schedule"]["ScheduleExpression"] == spec["Schedule"], (
        f"GetCrawler Schedule read back {got['Schedule']!r}, created with {spec['Schedule']!r}"
    )
    assert (got["Schedule"]["State"], got["State"]) == ("SCHEDULED", "READY"), (
        f"a crawler created with a schedule has schedule state {got['Schedule']['State']!r} "
        f"and crawler state {got['State']!r}; expected SCHEDULED and READY"
    )

    listed = glue.batch_get_crawlers(CrawlerNames=[name])["Crawlers"]
    assert [c["Name"] for c in listed] == [name] and listed[0]["TablePrefix"] == "landing_", (
        f"BatchGetCrawlers returned {[(c['Name'], c.get('TablePrefix')) for c in listed]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
