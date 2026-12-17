"""list-data-quality-evaluation-configs-single-item-pages-cover-unpaged-list."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-data-quality-evaluation-configs-single-item-pages-cover-unpaged-list"
GROUP = "pagination"
SERVICES = ["glue"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _drop(fn, *gone: str):
    """Cleanup that runs ``fn`` and tolerates only the resource's own not-found codes."""
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return undo


def _walk(glue, page_size: int | None) -> list:
    """Config names of every TABLE-level page in order, following NextToken to the end;
    ``page_size`` None sends no MaxResults."""
    pages = []
    token = None
    for _ in range(200):
        kwargs = {"Level": "TABLE"}
        if page_size is not None:
            kwargs["MaxResults"] = page_size
        if token:
            kwargs["NextToken"] = token
        resp = glue.list_data_quality_evaluation_configs(**kwargs)
        page = [c["Name"] for c in resp["DataQualityEvaluationConfigs"]]
        if page_size is not None:
            assert len(page) <= page_size, f"a page of size {page_size} held {len(page)} configs"
        pages.append(page)
        token = resp.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"listing with page size {page_size} did not end after 200 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging ListDataQualityEvaluationConfigs one item at a time returns each created config
    exactly once, the same set the unpaged listing returns.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_ListDataQualityEvaluationConfigs.html
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-dqpg-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_drop(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    database = ctx.unique_name("sim2real_dqpg_db_").replace("-", "_")
    table = "shipments"
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_drop(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    glue.create_table(DatabaseName=database, TableInput={
        "Name": table, "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {
            "Columns": [{"Name": "parcel", "Type": "string"}, {"Name": "weight", "Type": "double"}],
            "Location": f"s3://{bucket}/{table}/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary":
                          "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"},
        },
    })
    ctx.on_cleanup(_drop(lambda: glue.delete_table(DatabaseName=database, Name=table),
                         "EntityNotFoundException"))

    role = ctx.unique_name("sim2real-dqpg-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-table", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow", "Action": ["glue:GetDatabase", "glue:GetTable"],
             "Resource": [f"arn:aws:glue:{ctx.region}:{ctx.account}:catalog",
                          f"arn:aws:glue:{ctx.region}:{ctx.account}:database/{database}",
                          f"arn:aws:glue:{ctx.region}:{ctx.account}:table/{database}/{table}"]},
        ],
    }))
    ctx.on_cleanup(_drop(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-table"),
                         "NoSuchEntity"))

    # The schedule opens a year from now, so no evaluation runs while the configs exist.
    opens = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=400)
    mine = [ctx.unique_name(f"sim2real-dqpg-{i}-") for i in range(3)]
    for name in mine:
        request = dict(
            Name=name, Level="TABLE", Role=role_arn, ManagedRulesetName="SIMPLE",
            DataSource={"GlueTables": {"CatalogId": ctx.account, "DatabaseName": database,
                                       "TableNamePattern": table}},
            Triggers=["SCHEDULE"], ScheduleExpression="cron(0 3 1 6 ? *)", StartAt=opens,
            Tags={"sim2real": CHECK},
        )
        for attempt in range(8):
            try:
                glue.create_data_quality_evaluation_config(**request)
                break
            except ClientError as exc:
                # A new role can take a few seconds before Glue may assume it.
                err = exc.response["Error"]
                propagating = err["Code"] == "InvalidInputException" and err.get(
                    "Message", "").startswith("Unable to assume role")
                if not propagating or attempt == 7:
                    raise
                time.sleep(2 ** min(attempt, 3))
        ctx.on_cleanup(_drop(lambda n=name: glue.delete_data_quality_evaluation_config(Name=n),
                             "EntityNotFoundException"))

    deadline = time.monotonic() + 60
    while True:
        unpaged = [n for page in _walk(glue, None) for n in page]
        if set(mine) <= set(unpaged):
            break
        assert time.monotonic() < deadline, (
            f"after 60s the unpaged listing holds {len(set(mine) & set(unpaged))} of 3 configs"
        )
        time.sleep(1)

    single = _walk(glue, 1)
    flat = [n for page in single for n in page]
    assert len(flat) == len(set(flat)), (
        f"single-item paging returned {len(flat) - len(set(flat))} config(s) twice"
    )
    own_paged = [n for n in flat if n in mine]
    assert sorted(own_paged) == sorted(mine), (
        f"single-item pages hold {len(own_paged)} of the 3 created configs"
    )
    unpaged_mine = sorted(n for n in unpaged if n in mine)
    assert sorted(own_paged) == unpaged_mine, (
        f"single-item pages hold {len(own_paged)} created configs, the unpaged list "
        f"{len(unpaged_mine)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
