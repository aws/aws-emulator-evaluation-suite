"""id-mapping-table-create-get-list-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "id-mapping-table-create-get-list-delete"
GROUP = "id-mapping"
SERVICES = ["cleanrooms"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_TAG = {"sim2real": CHECK}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _until_role_usable(ctx, fn):
    """Call ``fn`` until a just-created role is assumable; a new role takes a while to propagate."""
    delay = 2.0
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err.get("Code") not in ("AccessDeniedException", "ValidationException"):
                raise
            if attempt == 7 or ctx.time_left() < 60:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _empty_bucket_and_delete(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _source_table(ctx, glue, bucket):
    """A Glue table of (rid, email) over a prefix of the check's own bucket; returns its ARN."""
    database = ctx.unique_name("sim2real_idmt_db_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    table = "people"
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": table,
            "TableType": "EXTERNAL_TABLE",
            "StorageDescriptor": {
                "Columns": [{"Name": "rid", "Type": "string"}, {"Name": "email", "Type": "string"}],
                "Location": f"s3://{bucket}/people/",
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
        lambda: glue.delete_table(DatabaseName=database, Name=table), "EntityNotFoundException"
    ))
    return f"arn:aws:glue:{ctx.region}:{ctx.account}:table/{database}/{table}", database


def _resolution_role(ctx, iam, bucket, database):
    """A role Entity Resolution assumes to read the table and write match output to the bucket."""
    name = ctx.unique_name("sim2real-idmt-er-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "entityresolution.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetPartitions"],
                "Resource": [
                    f"arn:aws:glue:{ctx.region}:{ctx.account}:catalog",
                    f"arn:aws:glue:{ctx.region}:{ctx.account}:database/{database}",
                    f"arn:aws:glue:{ctx.region}:{ctx.account}:table/{database}/*",
                ],
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:GetBucketLocation"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="read-source", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-source"), "NoSuchEntity"
    ))
    return arn


def _id_mapping_workflow(ctx, er, role_arn, table_arn, bucket):
    """A rule-based ID mapping workflow from a SOURCE to a TARGET ID namespace; returns its ARN."""
    schema = ctx.unique_name("sim2real-idmt-schema-")
    er.create_schema_mapping(
        schemaName=schema,
        mappedInputFields=[
            {"fieldName": "rid", "type": "UNIQUE_ID"},
            {"fieldName": "email", "type": "EMAIL_ADDRESS", "matchKey": "email"},
        ],
        tags=_TAG,
    )
    ctx.on_cleanup(_teardown(lambda: er.delete_schema_mapping(schemaName=schema),
                             "ResourceNotFoundException"))
    rules = [{"ruleName": "byEmail", "matchingKeys": ["email"]}]

    matcher = ctx.unique_name("sim2real-idmt-match-")
    matcher_arn = _until_role_usable(ctx, lambda: er.create_matching_workflow(
        workflowName=matcher,
        inputSourceConfig=[{"inputSourceARN": table_arn, "schemaName": schema}],
        outputSourceConfig=[{"outputS3Path": f"s3://{bucket}/matched/",
                             "output": [{"name": "rid"}, {"name": "email"}]}],
        resolutionTechniques={"resolutionType": "RULE_MATCHING",
                              "ruleBasedProperties": {"attributeMatchingModel": "ONE_TO_ONE",
                                                      "rules": rules}},
        roleArn=role_arn,
        tags=_TAG,
    ))["workflowArn"]
    ctx.on_cleanup(_teardown(lambda: er.delete_matching_workflow(workflowName=matcher),
                             "ResourceNotFoundException"))

    properties = [{
        "idMappingType": "RULE_BASED",
        "ruleBasedProperties": {
            "attributeMatchingModel": "ONE_TO_ONE",
            "recordMatchingModels": ["ONE_SOURCE_TO_ONE_TARGET"],
            "ruleDefinitionTypes": ["SOURCE", "TARGET"],
            "rules": rules,
        },
    }]
    namespaces = {}
    for ns_type, source_arn in (("SOURCE", table_arn), ("TARGET", matcher_arn)):
        ns_name = ctx.unique_name(f"sim2real-idmt-{ns_type.lower()}-")
        namespaces[ns_type] = _until_role_usable(ctx, lambda n=ns_name, t=ns_type, a=source_arn:
            er.create_id_namespace(
                idNamespaceName=n, type=t, roleArn=role_arn,
                inputSourceConfig=[{"inputSourceARN": a, "schemaName": schema}],
                idMappingWorkflowProperties=properties, tags=_TAG,
            ))["idNamespaceArn"]
        ctx.on_cleanup(_teardown(lambda n=ns_name: er.delete_id_namespace(idNamespaceName=n),
                                 "ResourceNotFoundException"))

    workflow = ctx.unique_name("sim2real-idmt-map-")
    workflow_arn = er.create_id_mapping_workflow(
        workflowName=workflow,
        inputSourceConfig=[
            {"inputSourceARN": namespaces["SOURCE"], "type": "SOURCE"},
            {"inputSourceARN": namespaces["TARGET"], "type": "TARGET"},
        ],
        idMappingTechniques={
            "idMappingType": "RULE_BASED",
            "ruleBasedProperties": {
                "attributeMatchingModel": "ONE_TO_ONE",
                "recordMatchingModel": "ONE_SOURCE_TO_ONE_TARGET",
                "ruleDefinitionType": "SOURCE",
                "rules": rules,
            },
        },
        tags=_TAG,
    )["workflowArn"]
    ctx.on_cleanup(_teardown(lambda: er.delete_id_mapping_workflow(workflowName=workflow),
                             "ResourceNotFoundException"))
    return workflow_arn, namespaces


def _delete_collaboration(cr, collab_id):
    """Delete the collaboration; a deleted one answers AccessDeniedException 'No such collaboration'."""
    try:
        cr.delete_collaboration(collaborationIdentifier=collab_id)
    except ClientError as exc:
        err = exc.response["Error"]
        if err.get("Code") == "ResourceNotFoundException":
            return
        if (err.get("Code"), err.get("Message")) == (
                "AccessDeniedException", f"No such collaboration: {collab_id}"):
            return
        raise


def _leave(cr, collab_id, membership_id):
    """The creator's ACTIVE membership cannot be deleted, so the collaboration goes first."""
    _delete_collaboration(cr, collab_id)
    _teardown(lambda: cr.delete_membership(membershipIdentifier=membership_id),
              "ResourceNotFoundException")()


def _listed(cr, membership_id):
    pages = cr.get_paginator("list_id_mapping_tables").paginate(membershipIdentifier=membership_id)
    return [s for page in pages for s in page["idMappingTableSummaries"]]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An ID mapping table over the member's own ID mapping workflow reads back, lists, and resolves
    its SOURCE and TARGET to the collaboration's ID namespace associations; delete removes it.
    """
    s3, glue, iam = ctx.client("s3"), ctx.client("glue"), ctx.client("iam")
    er, cr = ctx.client("entityresolution"), ctx.client("cleanrooms")

    bucket = ctx.unique_name("sim2real-idmt-").lower()
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="people/part-0.csv", Body=b"r1,ana@example.com\n")

    table_arn, database = _source_table(ctx, glue, bucket)
    role_arn = _resolution_role(ctx, iam, bucket, database)
    workflow_arn, namespaces = _id_mapping_workflow(ctx, er, role_arn, table_arn, bucket)

    collab = cr.create_collaboration(
        name=ctx.unique_name("sim2real-idmt-collab-"), description="id mapping",
        members=[], creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="owner", queryLogStatus="DISABLED", tags=_TAG,
    )["collaboration"]
    collab_id = collab["id"]
    ctx.on_cleanup(lambda: _delete_collaboration(cr, collab_id))
    membership = cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags=_TAG,
    )["membership"]
    membership_id = membership["id"]
    ctx.on_cleanup(lambda: _leave(cr, collab_id, membership_id))

    associations = {}
    for ns_type, ns_arn in namespaces.items():
        assoc = cr.create_id_namespace_association(
            membershipIdentifier=membership_id, name=ctx.unique_name(f"sim2real-{ns_type.lower()}-"),
            inputReferenceConfig={"inputReferenceArn": ns_arn, "manageResourcePolicies": True},
            tags=_TAG,
        )["idNamespaceAssociation"]
        associations[ns_type] = assoc["id"]
        ctx.on_cleanup(_teardown(
            lambda a=assoc["id"]: cr.delete_id_namespace_association(
                membershipIdentifier=membership_id, idNamespaceAssociationIdentifier=a),
            "ResourceNotFoundException"))

    name = ctx.unique_name("sim2real-idmt-table-")
    reference = {"inputReferenceArn": workflow_arn, "manageResourcePolicies": True}
    created = cr.create_id_mapping_table(
        membershipIdentifier=membership_id, name=name, description="maps source to target",
        inputReferenceConfig=reference, tags=_TAG,
    )["idMappingTable"]
    table_id = created["id"]
    ctx.on_cleanup(_teardown(
        lambda: cr.delete_id_mapping_table(membershipIdentifier=membership_id,
                                           idMappingTableIdentifier=table_id),
        "ResourceNotFoundException"))

    assert _UUID.match(table_id), f"CreateIdMappingTable id is not a UUID: {table_id!r}"
    want_arn = f"{membership['arn']}/idmappingtable/{table_id}"
    assert created["arn"] == want_arn, f"arn {created['arn']!r}, expected {want_arn!r}"
    echoed = {k: created.get(k) for k in ("name", "description", "membershipId", "membershipArn",
                                         "collaborationId", "collaborationArn",
                                         "inputReferenceConfig")}
    want = {"name": name, "description": "maps source to target", "membershipId": membership_id,
            "membershipArn": membership["arn"], "collaborationId": collab_id,
            "collaborationArn": collab["arn"], "inputReferenceConfig": reference}
    assert echoed == want, f"CreateIdMappingTable returned {echoed!r}, expected {want!r}"
    sources = sorted(
        (s["type"], s["idNamespaceAssociationId"])
        for s in created["inputReferenceProperties"]["idMappingTableInputSource"]
    )
    want_sources = sorted(associations.items())
    assert sources == want_sources, (
        f"input sources {sources!r}, expected the associations {want_sources!r}"
    )
    assert "kmsKeyArn" not in created, f"no key was given, yet kmsKeyArn={created['kmsKeyArn']!r}"

    got = cr.get_id_mapping_table(membershipIdentifier=membership_id,
                                  idMappingTableIdentifier=table_id)["idMappingTable"]
    for key in ("id", "arn", "name", "description", "membershipId", "collaborationId",
                "inputReferenceConfig", "inputReferenceProperties", "createTime"):
        assert got.get(key) == created.get(key), (
            f"GetIdMappingTable {key}={got.get(key)!r}, CreateIdMappingTable said {created.get(key)!r}"
        )

    rows = [s for s in _listed(cr, membership_id) if s["id"] == table_id]
    assert len(rows) == 1, f"ListIdMappingTables holds {len(rows)} rows for the table"
    row = {k: rows[0].get(k) for k in ("arn", "name", "description", "membershipId",
                                       "collaborationId", "inputReferenceConfig")}
    want_row = {"arn": want_arn, "name": name, "description": "maps source to target",
                "membershipId": membership_id, "collaborationId": collab_id,
                "inputReferenceConfig": reference}
    assert row == want_row, f"ListIdMappingTables row {row!r}, expected {want_row!r}"

    deleted = cr.delete_id_mapping_table(membershipIdentifier=membership_id,
                                         idMappingTableIdentifier=table_id)
    extra = sorted(k for k in deleted if k != "ResponseMetadata")
    assert extra == [], f"DeleteIdMappingTable returned members {extra!r}, expected none"

    code, message = _refusal(lambda: cr.get_id_mapping_table(
        membershipIdentifier=membership_id, idMappingTableIdentifier=table_id))
    # The message names both run ids; mask them so the wording is graded, not the ids.
    template = (message or "").replace(table_id, "<table>").replace(membership_id, "<membership>")
    gone = ("The ID mapping table: <table> does not exist for membership: <membership>."
            " Confirm the ID mapping table exists and try again.")
    assert (code, template) == ("ResourceNotFoundException", gone), (
        f"GetIdMappingTable after delete gave {(code, template)!r}"
    )
    left = [s["id"] for s in _listed(cr, membership_id) if s["id"] == table_id]
    assert left == [], f"ListIdMappingTables still lists the deleted table: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
