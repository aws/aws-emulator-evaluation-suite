"""deploy-cfn-cleanrooms-configured-table-association-round-trip-update-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-cleanrooms-configured-table-association-round-trip-update-and-delete"
GROUP = "deploy"
SERVICES = ["cleanrooms", "cloudformation"]

# CloudFormation helpers

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def _bounded(ctx, timeout_s):
    """timeout_s, cut to the time the runner has left less 10 s, so the wait fails first."""
    left = ctx.time_left()
    return timeout_s if left is None else max(1.0, min(timeout_s, left - 10.0))


def until_raises(ctx, fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    timeout_s = _bounded(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(ctx, fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    timeout_s = _bounded(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name>; its delete is registered before the call."""
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_MISSING = "ResourceNotFoundException"


def _open_collaboration(ctx, cr, label):
    """A one-member collaboration plus the caller's membership, torn down collaboration-first."""
    name = ctx.unique_name(f"sim2real-crcfn-{label}-")
    collab = cr.create_collaboration(
        name=name, description="target of a CloudFormation deploy", members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="owner", queryLogStatus="DISABLED", tags={"sim2real": name},
    )["collaboration"]
    member_ids = []
    ctx.on_cleanup(lambda cid=collab["id"]: _close_collaboration(cr, cid, member_ids))
    membership = cr.create_membership(
        collaborationIdentifier=collab["id"], queryLogStatus="DISABLED", tags={"sim2real": name},
    )["membership"]
    member_ids.append(membership["id"])
    return collab, membership


def _close_collaboration(cr, collab_id, member_ids):
    """The creator's active membership is refused a delete, so the collaboration goes first."""
    try:
        cr.delete_collaboration(collaborationIdentifier=collab_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _MISSING:
            raise
    for member_id in member_ids:
        deadline = time.monotonic() + 90
        status = None
        while status != "COLLABORATION_DELETED":
            status = cr.get_membership(membershipIdentifier=member_id)["membership"]["status"]
            if status != "COLLABORATION_DELETED":
                if time.monotonic() > deadline:
                    raise AssertionError(f"membership {member_id} still {status!r}")
                time.sleep(2)
        try:
            cr.delete_membership(membershipIdentifier=member_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _MISSING:
                raise


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_drop_bucket(s3, bucket):
    keys = [{"Key": o["Key"]} for o in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket)]
    if keys:
        s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _table_source(ctx, partition):
    """A role Clean Rooms can assume, then a bucket and Glue table it may read; ids returned."""
    iam, s3, glue = ctx.client("iam"), ctx.client("s3"), ctx.client("glue")
    role = ctx.unique_name("sim2real-crcfn-cta-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "cleanrooms.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": role}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    bucket = ctx.unique_name("sim2real-crcfn-cta-data-")
    s3.create_bucket(Bucket=bucket, **({} if ctx.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}))
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    s3.put_object(Bucket=bucket, Key="rows/part-0.csv", Body=b"7,north\n8,south\n")

    database = ctx.unique_name("sim2real_crcfn_db_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database),
                             "EntityNotFoundException"))
    glue.create_table(DatabaseName=database, TableInput={
        "Name": "regions", "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {
            "Columns": [{"Name": "id", "Type": "string"}, {"Name": "region", "Type": "string"}],
            "Location": f"s3://{bucket}/rows/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary":
                          "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}},
        },
    })
    scope = f"arn:{partition}:glue:{ctx.region}:{ctx.account}"
    reads = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["glue:GetDatabase", "glue:GetDatabases", "glue:GetTable", "glue:GetTables",
                    "glue:GetPartition", "glue:GetPartitions", "glue:BatchGetPartition"],
         "Resource": [f"{scope}:catalog", f"{scope}:database/{database}",
                      f"{scope}:table/{database}/regions"]},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"]},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="read-regions", PolicyDocument=json.dumps(reads))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role,
                                                            PolicyName="read-regions"),
                             "NoSuchEntity"))
    return role_arn, database


def _template(membership_id, table_id, role_arn, name, description):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Link": {"Type": "AWS::CleanRooms::ConfiguredTableAssociation",
                               "Properties": {
                                   "MembershipIdentifier": membership_id,
                                   "ConfiguredTableIdentifier": table_id,
                                   "RoleArn": role_arn,
                                   "Name": name,
                                   "Description": description,
                                   "Tags": [{"Key": "sim2real-link", "Value": name}],
                               }}},
        "Outputs": {
            "LinkRef": {"Value": {"Ref": "Link"}},
            "LinkArn": {"Value": {"Fn::GetAtt": ["Link", "Arn"]}},
            "LinkId": {"Value": {"Fn::GetAtt": ["Link", "ConfiguredTableAssociationIdentifier"]}},
        },
    })


def _deploy_once_role_works(ctx, cf, template):
    """Create the stack; a rollback only because the new role is not yet usable is retried.

    IAM exposes no propagation signal, so the first use of the role is the bounded retry point.
    """
    for attempt in range(4):
        stack = ctx.unique_name("sim2real-crcfn-cta-stack-")
        stack_id = create_stack(ctx, cf, stack, template)
        status = wait_stack(cf, stack_id)
        if status == "CREATE_COMPLETE":
            return stack, stack_id
        reasons = [e.get("ResourceStatusReason") or "" for e in stack_events(cf, stack_id)
                   if e["LogicalResourceId"] == "Link" and e["ResourceStatus"] == "CREATE_FAILED"]
        if not any("AccessDenied" in r or "Insufficient permissions" in r for r in reasons):
            raise AssertionError(f"stack ended {status!r}: {reasons!r}")
        delete_stack(cf, stack_id)
        time.sleep(5 * (attempt + 1))
    raise AssertionError(f"the association role never became usable: {reasons!r}")


def _link_view(link):
    return {k: link.get(k) for k in ("id", "arn", "name", "description", "roleArn",
                                     "configuredTableId", "configuredTableArn", "membershipId",
                                     "membershipArn")}


def _schema_names(cr, collab_id):
    return [s["name"] for s in paginate(cr, "list_schemas", "schemaSummaries",
                                        collaborationIdentifier=collab_id)]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation configured table association makes its Glue table a collaboration schema.

    Ref, GetAtt values and properties match Clean Rooms; the schema carries the table's columns; a
    description update keeps the association, and the stack delete removes it and its schema.
    """
    cf = ctx.client("cloudformation")
    cr = ctx.client("cleanrooms")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    role_arn, database = _table_source(ctx, partition)
    table_name = ctx.unique_name("sim2real-crcfn-cta-table-")
    table = cr.create_configured_table(
        name=table_name,
        tableReference={"glue": {"databaseName": database, "tableName": "regions"}},
        allowedColumns=["id", "region"], analysisMethod="DIRECT_QUERY",
        tags={"sim2real": table_name},
    )["configuredTable"]
    ctx.on_cleanup(_teardown(lambda tid=table["id"]: cr.delete_configured_table(
        configuredTableIdentifier=tid), _MISSING))
    collab, membership = _open_collaboration(ctx, cr, "cta")
    member_id = membership["id"]
    name = ctx.unique_name("sim2real_link_").replace("-", "_")

    stack, stack_id = _deploy_once_role_works(
        ctx, cf, _template(member_id, table["id"], role_arn, name, "first description"))
    out = stack_outputs(cf, stack_id)

    listed = until(ctx, lambda: paginate(cr, "list_configured_table_associations",
                                    "configuredTableAssociationSummaries",
                                    membershipIdentifier=member_id), bool)
    listed_view = [(t["name"], f"{t['id']}|{t['membershipId']}", t["arn"]) for t in listed]
    assert listed_view == [(name, out["LinkRef"], out["LinkArn"])], (
        f"ListConfiguredTableAssociations {listed_view!r} for Ref {out['LinkRef']!r}"
    )
    link_id = out["LinkId"]
    link = cr.get_configured_table_association(
        membershipIdentifier=member_id, configuredTableAssociationIdentifier=link_id
    )["configuredTableAssociation"]
    got = _link_view(link)
    want = {"id": link_id, "arn": out["LinkArn"], "name": name, "description": "first description",
            "roleArn": role_arn, "configuredTableId": table["id"],
            "configuredTableArn": table["arn"], "membershipId": member_id,
            "membershipArn": membership["arn"]}
    assert got == want, f"GetConfiguredTableAssociation {got!r}"
    link_tags = cr.list_tags_for_resource(resourceArn=link["arn"])["tags"]
    want_tags = {"sim2real": stack, "sim2real-link": name,
                 "aws:cloudformation:stack-name": stack, "aws:cloudformation:stack-id": stack_id,
                 "aws:cloudformation:logical-id": "Link"}
    assert link_tags == want_tags, f"tags {link_tags!r}"

    # The association's use: the table is now a schema of the collaboration, with its columns.
    names = until(ctx, lambda: _schema_names(cr, collab["id"]), lambda n: name in n)
    assert names == [name], f"ListSchemas {names!r}"
    batch = cr.batch_get_schema(collaborationIdentifier=collab["id"], names=[name])
    schemas = [(s["name"], s["type"], s["analysisMethod"], sorted(c["name"] for c in s["columns"]),
                s["creatorAccountId"]) for s in batch["schemas"]]
    assert (schemas, batch["errors"]) == (
        [(name, "TABLE", "DIRECT_QUERY", ["id", "region"], ctx.account)], []
    ), f"BatchGetSchema {schemas!r} errors {batch['errors']!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(
        member_id, table["id"], role_arn, name, "second description"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"description update ended {status!r}"
    assert stack_outputs(cf, stack_id)["LinkId"] == link_id, "the update replaced the association"
    after = until(ctx, lambda: cr.get_configured_table_association(
        membershipIdentifier=member_id, configuredTableAssociationIdentifier=link_id
    )["configuredTableAssociation"], lambda t: t["description"] == "second description")
    want_after = {**want, "description": "second description"}
    assert _link_view(after) == want_after, (
        f"GetConfiguredTableAssociation after the update {_link_view(after)!r}"
    )
    assert after["createTime"] == link["createTime"], (
        f"createTime {after['createTime']!r} after the update, was {link['createTime']!r}"
    )
    still = _schema_names(cr, collab["id"])
    assert still == [name], f"ListSchemas after the update {still!r}"

    delete_stack(cf, stack_id)
    read = lambda: cr.get_configured_table_association(  # noqa: E731
        membershipIdentifier=member_id, configuredTableAssociationIdentifier=link_id)
    until_raises(ctx, read)
    gone = ("ResourceNotFoundException",
            f"No configured table association found for membership {member_id} and table {link_id}")
    expect_error(read, *gone)
    left = until(ctx, lambda: _schema_names(cr, collab["id"]), lambda n: name not in n)
    assert left == [], f"ListSchemas after the stack delete {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
