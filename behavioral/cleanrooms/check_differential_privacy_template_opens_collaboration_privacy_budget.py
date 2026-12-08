"""differential-privacy-template-opens-collaboration-privacy-budget."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "differential-privacy-template-opens-collaboration-privacy-budget"
GROUP = "privacy-budgets"
SERVICES = ["cleanrooms"]

ROWS = "user_id,amount\nu1,5\nu2,7\nu3,9\n"


def _teardown(undo, *not_found):
    """Run undo(); only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what, cap_s=180.0):
    """Poll read() until done(value); the wait is bounded by the check's remaining time."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(10.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _end_collaboration(cr, collab_id, membership_id):
    """The creator's own membership stays ACTIVE until its collaboration is deleted."""
    try:
        cr.delete_collaboration(collaborationIdentifier=collab_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 40
    status = None
    while time.monotonic() < deadline:
        status = cr.get_membership(membershipIdentifier=membership_id)["membership"]["status"]
        if status == "COLLABORATION_DELETED":
            cr.delete_membership(membershipIdentifier=membership_id)
            return
        time.sleep(2)
    raise AssertionError(f"membership never read COLLABORATION_DELETED; last status {status!r}")


def _empty_bucket_then_delete(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _collab_budgets(cr, collab_id):
    out = []
    for page in cr.get_paginator("list_collaboration_privacy_budgets").paginate(
        collaborationIdentifier=collab_id, privacyBudgetType="DIFFERENTIAL_PRIVACY"
    ):
        out.extend(page["collaborationPrivacyBudgetSummaries"])
    return out


def _member_budgets(cr, membership_id):
    out = []
    for page in cr.get_paginator("list_privacy_budgets").paginate(
        membershipIdentifier=membership_id, privacyBudgetType="DIFFERENTIAL_PRIVACY"
    ):
        out.extend(page["privacyBudgetSummaries"])
    return out


def _associate_when_role_usable(cr, membership_id, table_id, name, role_arn):
    """A new role reaches Clean Rooms after IAM propagates it; retry its first use a bounded number of times."""
    delay = 2.0
    for attempt in range(8):
        try:
            return cr.create_configured_table_association(
                membershipIdentifier=membership_id,
                configuredTableIdentifier=table_id,
                name=name,
                roleArn=role_arn,
            )["configuredTableAssociation"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("ValidationException", "AccessDeniedException") or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A differential privacy budget template opens one budget a collaboration lists with the template's
    epsilon and untouched query counts; deleting the template closes it in both listings.

    Reference: https://docs.aws.amazon.com/clean-rooms/latest/userguide/differential-privacy.html
    """
    cr = ctx.client("cleanrooms")
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    account = ctx.client("sts").get_caller_identity()["Account"]

    bucket = ctx.unique_name("sim2real-behav-crpb-")
    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="spend/spend.csv", Body=ROWS.encode(), ContentType="text/csv")

    database = ctx.unique_name("sim2real_behav_crpb_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": "spend",
            "TableType": "EXTERNAL_TABLE",
            "Parameters": {"classification": "csv", "skip.header.line.count": "1"},
            "StorageDescriptor": {
                "Columns": [{"Name": "user_id", "Type": "string"}, {"Name": "amount", "Type": "int"}],
                "Location": f"s3://{bucket}/spend/",
                "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
                "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
                "SerdeInfo": {
                    "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                    "Parameters": {"field.delim": ","},
                },
            },
        },
    )
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_table(DatabaseName=database, Name="spend"), "EntityNotFoundException"))

    role_name = ctx.unique_name("sim2real-behav-crpb-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "cleanrooms.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    read_policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetTables", "glue:GetPartitions"],
         "Resource": [f"arn:aws:glue:{ctx.region}:{account}:catalog",
                      f"arn:aws:glue:{ctx.region}:{account}:database/{database}",
                      f"arn:aws:glue:{ctx.region}:{account}:table/{database}/*"]},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
    ]}
    iam.put_role_policy(RoleName=role_name, PolicyName="read-spend", PolicyDocument=json.dumps(read_policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="read-spend"), "NoSuchEntity"))

    collab = cr.create_collaboration(
        name=ctx.unique_name("sim2real-behav-crpb-"),
        description="differential privacy budget",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="owner",
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["collaboration"]
    collab_id = collab["id"]
    membership_id = cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags={"sim2real": CHECK}
    )["membership"]["id"]
    ctx.on_cleanup(lambda: _end_collaboration(cr, collab_id, membership_id))

    table_id = cr.create_configured_table(
        name=ctx.unique_name("sim2real-behav-crpb-"),
        tableReference={"glue": {"databaseName": database, "tableName": "spend"}},
        allowedColumns=["user_id", "amount"],
        analysisMethod="DIRECT_QUERY",
        tags={"sim2real": CHECK},
    )["configuredTable"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: cr.delete_configured_table(configuredTableIdentifier=table_id), "ResourceNotFoundException"))
    cr.create_configured_table_analysis_rule(
        configuredTableIdentifier=table_id,
        analysisRuleType="CUSTOM",
        analysisRulePolicy={"v1": {"custom": {
            "allowedAnalyses": ["ANY_QUERY"],
            "allowedAnalysisProviders": [account],
            "differentialPrivacy": {"columns": [{"name": "user_id"}]},
        }}},
    )

    association = _associate_when_role_usable(cr, membership_id, table_id, "spend", role_arn)
    association_id = association["id"]
    ctx.on_cleanup(_teardown(
        lambda: cr.delete_configured_table_association(
            membershipIdentifier=membership_id, configuredTableAssociationIdentifier=association_id),
        "ResourceNotFoundException"))

    before = _collab_budgets(cr, collab_id)
    assert before == [], f"a collaboration with no privacy budget template already lists budgets: {before!r}"

    template = cr.create_privacy_budget_template(
        membershipIdentifier=membership_id,
        autoRefresh="NONE",
        privacyBudgetType="DIFFERENTIAL_PRIVACY",
        parameters={"differentialPrivacy": {"epsilon": 4, "usersNoisePerQuery": 20}},
    )["privacyBudgetTemplate"]
    template_id = template["id"]
    ctx.on_cleanup(_teardown(
        lambda: cr.delete_privacy_budget_template(
            membershipIdentifier=membership_id, privacyBudgetTemplateIdentifier=template_id),
        "ResourceNotFoundException"))

    budgets = _wait_for(ctx, lambda: _collab_budgets(cr, collab_id), lambda v: len(v) > 0,
                        "a collaboration privacy budget for the new template")
    assert len(budgets) == 1, f"expected one budget for one protected table, got {budgets!r}"
    budget = budgets[0]
    assert budget["privacyBudgetTemplateId"] == template_id, (
        f"budget names template {budget['privacyBudgetTemplateId']!r}, expected the one just created")
    assert budget["privacyBudgetTemplateArn"] == template["arn"], (
        f"budget template ARN {budget['privacyBudgetTemplateArn']!r} differs from the template's {template['arn']!r}")
    assert budget["collaborationId"] == collab_id and budget["collaborationArn"] == collab["arn"], (
        f"budget belongs to {budget['collaborationId']!r} / {budget['collaborationArn']!r}, not this collaboration")
    assert budget["creatorAccountId"] == account, (
        "budget creatorAccountId is not the caller's account as read from STS")
    assert budget["type"] == "DIFFERENTIAL_PRIVACY", f"budget type {budget['type']!r}"
    dp = budget["budget"]["differentialPrivacy"]
    assert dp["epsilon"] == 4, f"budget epsilon {dp['epsilon']!r}, expected the template's 4"
    aggregations = dp["aggregations"]
    assert aggregations, f"budget carries no aggregations: {dp!r}"
    spent = [a for a in aggregations if a["remainingCount"] != a["maxCount"] or a["maxCount"] <= 0]
    assert not spent, f"no query ran, yet these aggregations are not full and positive: {spent!r}"

    member_view = _member_budgets(cr, membership_id)
    assert [b["id"] for b in member_view] == [budget["id"]], (
        f"the membership lists budgets {[b['id'] for b in member_view]!r}, the collaboration lists {budget['id']!r}")
    assert member_view[0]["membershipId"] == membership_id, (
        f"membership-side budget names membership {member_view[0]['membershipId']!r}")

    cr.delete_privacy_budget_template(
        membershipIdentifier=membership_id, privacyBudgetTemplateIdentifier=template_id)
    after = _wait_for(ctx, lambda: _collab_budgets(cr, collab_id), lambda v: v == [],
                      "the collaboration budget listing empty after the template was deleted")
    assert after == [], f"budgets outlived their template: {after!r}"
    member_after = _wait_for(ctx, lambda: _member_budgets(cr, membership_id), lambda v: v == [],
                             "the membership budget listing empty after the template was deleted")
    assert member_after == [], f"the membership still lists budgets after the template was deleted: {member_after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
