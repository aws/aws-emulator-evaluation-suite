"""id-namespace-association-to-missing-namespace-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "id-namespace-association-to-missing-namespace-rejected"
GROUP = "id-namespaces"
SERVICES = ["cleanrooms"]

PEOPLE = "pid,mail\np1,first@example.com\np2,second@example.com\n"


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


def _error(fn):
    """The parsed error of a call AWS refuses; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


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


def _source_namespace(er, name, table_arn, schema, role_arn):
    """Create a rule-based source ID namespace; the new role reaches Entity Resolution only after IAM
    propagates it, so its first use is retried a bounded number of times."""
    delay = 2.0
    for attempt in range(8):
        try:
            return er.create_id_namespace(
                idNamespaceName=name,
                description="people source",
                type="SOURCE",
                inputSourceConfig=[{"inputSourceARN": table_arn, "schemaName": schema}],
                idMappingWorkflowProperties=[{
                    "idMappingType": "RULE_BASED",
                    "ruleBasedProperties": {
                        "rules": [{"ruleName": "mailmatch", "matchingKeys": ["mail"]}],
                        "ruleDefinitionTypes": ["SOURCE"],
                        "attributeMatchingModel": "ONE_TO_ONE",
                        "recordMatchingModels": ["ONE_SOURCE_TO_ONE_TARGET"],
                    },
                }],
                roleArn=role_arn,
                tags={"sim2real": CHECK},
            )["idNamespaceArn"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("ValidationException", "AccessDeniedException") or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _collab_associations(cr, collab_id):
    out = []
    for page in cr.get_paginator("list_collaboration_id_namespace_associations").paginate(
        collaborationIdentifier=collab_id
    ):
        out.extend(page["collaborationIdNamespaceAssociationSummaries"])
    return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Associating an ID namespace that does not exist is refused with ResourceNotFoundException and
    leaves the collaboration without associations; once that namespace exists the same call succeeds.

    Reference: https://docs.aws.amazon.com/clean-rooms/latest/userguide/create-new-id-namespace.html
    """
    cr = ctx.client("cleanrooms")
    er = ctx.client("entityresolution")
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    account = ctx.client("sts").get_caller_identity()["Account"]

    bucket = ctx.unique_name("sim2real-behav-crns-")
    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="people/people.csv", Body=PEOPLE.encode(), ContentType="text/csv")

    database = ctx.unique_name("sim2real_behav_crns_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": "people",
            "TableType": "EXTERNAL_TABLE",
            "Parameters": {"classification": "csv", "skip.header.line.count": "1"},
            "StorageDescriptor": {
                "Columns": [{"Name": "pid", "Type": "string"}, {"Name": "mail", "Type": "string"}],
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
        lambda: glue.delete_table(DatabaseName=database, Name="people"), "EntityNotFoundException"))
    table_arn = f"arn:aws:glue:{ctx.region}:{account}:table/{database}/people"

    role_name = ctx.unique_name("sim2real-behav-crns-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "entityresolution.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    read_policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetPartitions", "glue:GetSchema"],
         "Resource": [f"arn:aws:glue:{ctx.region}:{account}:catalog",
                      f"arn:aws:glue:{ctx.region}:{account}:database/{database}", table_arn]},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
    ]}
    iam.put_role_policy(RoleName=role_name, PolicyName="read-people", PolicyDocument=json.dumps(read_policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="read-people"), "NoSuchEntity"))

    schema = ctx.unique_name("sim2real-behav-crns-")
    er.create_schema_mapping(
        schemaName=schema,
        mappedInputFields=[{"fieldName": "pid", "type": "UNIQUE_ID"},
                           {"fieldName": "mail", "type": "EMAIL_ADDRESS", "matchKey": "mail"}],
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: er.delete_schema_mapping(schemaName=schema), "ResourceNotFoundException"))

    ns_name = ctx.unique_name("sim2real-behav-crns-")
    ns_arn = f"arn:aws:entityresolution:{ctx.region}:{account}:idnamespace/{ns_name}"

    collab = cr.create_collaboration(
        name=ctx.unique_name("sim2real-behav-crns-"),
        description="id namespace association",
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

    def associate():
        return cr.create_id_namespace_association(
            membershipIdentifier=membership_id,
            name="people-link",
            inputReferenceConfig={"inputReferenceArn": ns_arn, "manageResourcePolicies": True},
            tags={"sim2real": CHECK},
        )["idNamespaceAssociation"]

    refused = _error(associate)
    assert refused["Error"]["Code"] == "ResourceNotFoundException", (
        f"associating a namespace that does not exist answered {refused['Error']['Code']!r}")
    template = refused["Error"]["Message"].replace(ns_arn, "<namespace-arn>")
    assert template == (
        "The resource ARN: <namespace-arn> does not exist for operation: entityresolution:GetIdNamespace."
    ), f"refusal message, namespace ARN masked, was {template!r}"
    none_listed = _collab_associations(cr, collab_id)
    assert none_listed == [], f"the refused call still left associations: {none_listed!r}"

    made_arn = _source_namespace(er, ns_name, table_arn, schema, role_arn)
    ctx.on_cleanup(_teardown(lambda: er.delete_id_namespace(idNamespaceName=ns_name), "ResourceNotFoundException"))
    assert made_arn == ns_arn, f"the namespace was created as {made_arn!r}, expected the ARN the refusal named"

    created = associate()
    assoc_id = created["id"]
    ctx.on_cleanup(_teardown(
        lambda: cr.delete_id_namespace_association(
            membershipIdentifier=membership_id, idNamespaceAssociationIdentifier=assoc_id),
        "ResourceNotFoundException"))
    seen = cr.get_collaboration_id_namespace_association(
        collaborationIdentifier=collab_id, idNamespaceAssociationIdentifier=assoc_id
    )["collaborationIdNamespaceAssociation"]
    assert seen["name"] == "people-link", f"the collaboration read shows name {seen['name']!r}"
    assert seen["inputReferenceConfig"]["inputReferenceArn"] == ns_arn, (
        f"the association points at {seen['inputReferenceConfig']!r}, not the namespace now created")
    listed = [a["id"] for a in _collab_associations(cr, collab_id)]
    assert listed == [assoc_id], f"the collaboration lists {listed!r}, expected only the new association"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
