"""id-namespace-association-rename-seen-through-collaboration."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "id-namespace-association-rename-seen-through-collaboration"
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


def _outcome(fn):
    """('ok', result) when the call succeeds, ('refused', parsed error) when AWS refuses it."""
    try:
        return ("ok", fn())
    except ClientError as exc:
        return ("refused", exc.response)


def _poll(ctx, read, settled, what):
    """Read until settled(value) holds; the deadline is capped by the check's remaining time, floor 15 s."""
    deadline = time.monotonic() + 120.0
    left = ctx.time_left()
    if left is not None:
        deadline = min(deadline, time.monotonic() + max(15.0, left - 60.0))
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold by the deadline; last read {value!r}")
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Renaming an ID namespace association on the membership side is what the collaboration-side
    read and listing return, the source namespace type kept; after deletion both views drop it.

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
    ns_arn = _source_namespace(er, ns_name, table_arn, schema, role_arn)
    ctx.on_cleanup(_teardown(lambda: er.delete_id_namespace(idNamespaceName=ns_name), "ResourceNotFoundException"))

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

    created = cr.create_id_namespace_association(
        membershipIdentifier=membership_id,
        name="people-before",
        description="first label",
        inputReferenceConfig={"inputReferenceArn": ns_arn, "manageResourcePolicies": True},
        tags={"sim2real": CHECK},
    )["idNamespaceAssociation"]
    assoc_id = created["id"]
    ctx.on_cleanup(_teardown(
        lambda: cr.delete_id_namespace_association(
            membershipIdentifier=membership_id, idNamespaceAssociationIdentifier=assoc_id),
        "ResourceNotFoundException"))

    updated = cr.update_id_namespace_association(
        membershipIdentifier=membership_id,
        idNamespaceAssociationIdentifier=assoc_id,
        name="people-after",
        description="second label",
    )["idNamespaceAssociation"]
    assert updated["id"] == assoc_id, "the update answered for a different association"

    seen = cr.get_collaboration_id_namespace_association(
        collaborationIdentifier=collab_id, idNamespaceAssociationIdentifier=assoc_id
    )["collaborationIdNamespaceAssociation"]
    assert (seen["name"], seen.get("description")) == ("people-after", "second label"), (
        f"the collaboration read shows {seen['name']!r} / {seen.get('description')!r}, "
        f"expected the renamed 'people-after' / 'second label'")
    assert seen["arn"] == created["arn"] and seen["collaborationArn"] == collab["arn"], (
        f"the collaboration read names ARNs {seen['arn']!r} / {seen['collaborationArn']!r}")
    assert seen["creatorAccountId"] == account, "the collaboration read names another creator account"
    assert seen["inputReferenceConfig"]["inputReferenceArn"] == ns_arn, (
        f"the association points at {seen['inputReferenceConfig']!r}, not the namespace it was made from")
    assert seen["inputReferenceProperties"]["idNamespaceType"] == "SOURCE", (
        f"namespace type read through the collaboration is {seen['inputReferenceProperties']!r}")

    member_side = cr.get_id_namespace_association(
        membershipIdentifier=membership_id, idNamespaceAssociationIdentifier=assoc_id
    )["idNamespaceAssociation"]
    assert member_side["name"] == "people-after", (
        f"the membership read still shows {member_side['name']!r} after the rename")

    listed = _collab_associations(cr, collab_id)
    assert [(a["id"], a["name"]) for a in listed] == [(assoc_id, "people-after")], (
        f"the collaboration lists {[(a['id'], a['name']) for a in listed]!r}, expected only the renamed association")

    cr.delete_id_namespace_association(
        membershipIdentifier=membership_id, idNamespaceAssociationIdentifier=assoc_id)
    gone = _poll(ctx, lambda: _outcome(lambda: cr.get_collaboration_id_namespace_association(
        collaborationIdentifier=collab_id, idNamespaceAssociationIdentifier=assoc_id)),
        lambda v: v[0] == "refused", "the collaboration read of the deleted association refused")[1]
    assert gone["Error"]["Code"] == "ResourceNotFoundException", (
        f"reading the deleted association answered {gone['Error']['Code']!r}")
    template = gone["Error"]["Message"].replace(assoc_id, "<association-id>").replace(collab_id, "<collaboration-id>")
    assert template == (
        "The ID namespace association: <association-id> does not exist for collaboration: <collaboration-id>. "
        "Confirm the ID namespace association exists and try again."
    ), f"not-found message, ids masked, was {template!r}"
    member_gone = _poll(ctx, lambda: _outcome(lambda: cr.get_id_namespace_association(
        membershipIdentifier=membership_id, idNamespaceAssociationIdentifier=assoc_id)),
        lambda v: v[0] == "refused", "the membership read of the deleted association refused")[1]
    assert member_gone["Error"]["Code"] == "ResourceNotFoundException", (
        f"the membership read of the deleted association answered {member_gone['Error']['Code']!r}")
    member_listed = _poll(ctx, lambda: [
        a["id"]
        for page in cr.get_paginator("list_id_namespace_associations").paginate(membershipIdentifier=membership_id)
        for a in page["idNamespaceAssociationSummaries"]
    ], lambda v: v == [], "the membership listing empty after deletion")
    assert member_listed == [], f"the membership still lists {len(member_listed)} association(s) after deletion"
    remaining = _poll(ctx, lambda: _collab_associations(cr, collab_id), lambda v: v == [],
                      "the collaboration listing empty after deletion")
    assert remaining == [], f"the collaboration still lists associations after deletion: {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
