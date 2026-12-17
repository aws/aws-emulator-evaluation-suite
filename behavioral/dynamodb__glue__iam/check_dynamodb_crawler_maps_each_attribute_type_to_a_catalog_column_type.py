"""dynamodb-crawler-maps-each-attribute-type-to-a-catalog-column-type."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dynamodb-crawler-maps-each-attribute-type-to-a-catalog-column-type"
GROUP = "crawler-classification"
SERVICES = ["dynamodb", "glue", "iam"]


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _crawler_role(ctx, iam, table_arn: str, database: str) -> str:
    """A role Glue assumes that may read only the one table and write only the one database."""
    name = ctx.unique_name("sim2real-xsvc-ddbcrawl-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    partition = arn.split(":")[1]
    scope = f"arn:{partition}:glue:{ctx.region}:{ctx.account}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["dynamodb:DescribeTable", "dynamodb:Scan"], "Resource": table_arn},
            {
                "Effect": "Allow",
                "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetTables", "glue:CreateTable",
                           "glue:UpdateTable", "glue:BatchGetPartition", "glue:GetPartitions"],
                "Resource": [f"{scope}:catalog", f"{scope}:database/{database}", f"{scope}:table/{database}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws-glue/crawlers*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="crawl-one-table", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="crawl-one-table"), "NoSuchEntity")
    )
    return arn


def _finished_crawl(ctx, glue, crawler: str) -> dict:
    """The crawler's LastCrawl once it is READY again after a crawl."""
    deadline = time.monotonic() + max(ctx.time_left() - 90, 30)
    while True:
        state = glue.get_crawler(Name=crawler)["Crawler"]
        if state["State"] == "READY" and state.get("LastCrawl"):
            return state["LastCrawl"]
        assert time.monotonic() < deadline, f"crawler still {state['State']!r} when its time ran out"
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A crawler over a DynamoDB table records one catalog column per item attribute, typed from the
    attribute's DynamoDB type: strings, numbers, booleans, sets, lists and nested maps.
    """
    dynamodb = ctx.client("dynamodb")
    glue = ctx.client("glue")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-ddbtypes-")
    table_arn = dynamodb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: dynamodb.delete_table(TableName=table), "ResourceNotFoundException"))
    dynamodb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    for pk, count, ratio, flag, label in (("a", "3", "0.25", True, "red"), ("b", "11", "1.5", False, "blue")):
        dynamodb.put_item(TableName=table, Item={
            "pk": {"S": pk},
            "count": {"N": count},
            "ratio": {"N": ratio},
            "flag": {"BOOL": flag},
            "labels": {"SS": [label, "shared"]},
            "history": {"L": [{"S": "x"}, {"S": "y"}]},
            "dims": {"M": {"depth": {"N": count}, "unit": {"S": "cm"}}},
        })

    database = ctx.unique_name("sim2real-xsvc-ddbtypesdb-")
    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    role_arn = _crawler_role(ctx, iam, table_arn, database)

    crawler = ctx.unique_name("sim2real-xsvc-ddbtypescr-")
    # A role just created can be refused as not assumable for a short while; retry that one shape.
    for attempt in range(10):
        try:
            glue.create_crawler(
                Name=crawler, Role=role_arn, DatabaseName=database,
                Targets={"DynamoDBTargets": [{"Path": table}]}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if "unable to assume" not in exc.response["Error"]["Message"] or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: glue.delete_crawler(Name=crawler), "EntityNotFoundException"))
    logs = ctx.client("logs")
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_log_stream(logGroupName="/aws-glue/crawlers", logStreamName=crawler),
        "ResourceNotFoundException",
    ))

    glue.start_crawler(Name=crawler)
    crawl = _finished_crawl(ctx, glue, crawler)
    assert crawl["Status"] == "SUCCEEDED", f"crawl ended {crawl['Status']!r}: {crawl.get('ErrorMessage')!r}"

    catalog = [t for page in glue.get_paginator("get_tables").paginate(DatabaseName=database) for t in page["TableList"]]
    assert len(catalog) == 1, f"expected one catalog table from the crawl, found {[t['Name'] for t in catalog]!r}"
    columns = {c["Name"]: c["Type"] for c in catalog[0]["StorageDescriptor"]["Columns"]}
    dims = columns.pop("dims", "")
    assert columns == {
        "pk": "string",
        "count": "bigint",
        "ratio": "double",
        "flag": "boolean",
        "labels": "set<string>",
        "history": "array<string>",
    }, f"crawled column types were {columns!r}"
    # A DynamoDB map keeps no field order, so the struct's fields are compared as a set.
    assert dims.startswith("struct<") and dims.endswith(">"), f"map attribute was typed {dims!r}"
    fields = set(dims[len("struct<"):-1].split(","))
    assert fields == {"depth:bigint", "unit:string"}, f"map attribute struct fields were {sorted(fields)!r}"
    params = catalog[0]["Parameters"]
    assert params["classification"] == "dynamodb", f"classification was {params.get('classification')!r}"
    assert params["hashKey"] == "pk", f"hashKey parameter was {params.get('hashKey')!r}"
    assert params["recordCount"] == "2", f"recordCount parameter was {params.get('recordCount')!r}"
    assert params["UPDATED_BY_CRAWLER"] == crawler, "UPDATED_BY_CRAWLER does not name the check's crawler"
    assert catalog[0]["StorageDescriptor"]["Location"] == table_arn, "catalog table Location is not the table ARN"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
