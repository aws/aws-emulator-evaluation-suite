"""id-namespace-association-update-with-empty-mapping-config-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'id-namespace-association-update-with-empty-mapping-config-rejected'
GROUP = 'id-namespaces'
SERVICES = ['cleanrooms', 'entityresolution', 'glue', 'iam', 's3']

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the refusal; an accepted request raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was expected to be refused but was accepted: {answer!r}")


def _until_role_usable(fn):
    """Call ``fn``, retrying a bounded number of times while a new role propagates."""
    gap = 2.0
    for n in range(9):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException"):
                raise
            if n == 8:
                raise
        time.sleep(gap)
        gap = min(gap * 2, 20.0)
    raise AssertionError("unreachable")


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _wind_down(cr, collab_id: str, held: list) -> None:
    """Delete the collaboration, then the creator membership it leaves behind."""
    cr.delete_collaboration(collaborationIdentifier=collab_id)
    for membership_id in held:
        stop = time.monotonic() + 60
        while True:
            try:
                state = cr.get_membership(membershipIdentifier=membership_id)["membership"]["status"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
                break
            if state != "ACTIVE":
                _teardown(lambda m=membership_id: cr.delete_membership(membershipIdentifier=m),
                          "ResourceNotFoundException")()
                break
            assert time.monotonic() < stop, "membership stayed ACTIVE after its collaboration went"
            time.sleep(2)


def _flag(cr, membership_id: str, assoc_id: str, collab_id: str) -> tuple:
    """The dimension flag as the membership side and the collaboration side read it."""
    mine = cr.get_id_namespace_association(
        membershipIdentifier=membership_id, idNamespaceAssociationIdentifier=assoc_id
    )["idNamespaceAssociation"]
    shared = cr.get_collaboration_id_namespace_association(
        collaborationIdentifier=collab_id, idNamespaceAssociationIdentifier=assoc_id
    )["collaborationIdNamespaceAssociation"]
    return (mine.get("idMappingConfig", {}).get("allowUseAsDimensionColumn"),
            shared.get("idMappingConfig", {}).get("allowUseAsDimensionColumn"))


def _await_flag(cr, membership_id: str, assoc_id: str, collab_id: str, want: tuple) -> tuple:
    """Read both views until they show ``want`` or a bounded wait ends; return the last read."""
    stop = time.monotonic() + 30
    seen = _flag(cr, membership_id, assoc_id, collab_id)
    while True:
        if seen == want or time.monotonic() > stop:
            return seen
        time.sleep(2)
        seen = _flag(cr, membership_id, assoc_id, collab_id)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An update whose idMappingConfig omits allowUseAsDimensionColumn is refused with
    ValidationException and leaves the flag as it was; an explicit false is applied.

    Reference: https://docs.aws.amazon.com/clean-rooms/latest/apireference/API_IdMappingConfig.html
    """
    cr = ctx.client("cleanrooms")
    # The member is modelled as required; this client sends the object without it.
    raw = ctx.client("cleanrooms", config=Config(parameter_validation=False))
    er = ctx.client("entityresolution")
    mark = {"sim2real": CHECK}

    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    acct, reg = ctx.account, ctx.region

    bucket = ctx.unique_name("sim2real-crdim-").lower()
    # S3 refuses a LocationConstraint naming us-east-1.
    if reg == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": reg})
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="contacts/rows.csv",
                  Body=b"contact_id,phone\nc-1,+12065550100\nc-2,+12065550101\n")

    db = ctx.unique_name("sim2real_crdim_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    glue.create_table(DatabaseName=db, TableInput={
        "Name": "contacts", "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv", "skip.header.line.count": "1"},
        "StorageDescriptor": {
            "Columns": [{"Name": "contact_id", "Type": "string"}, {"Name": "phone", "Type": "string"}],
            "Location": f"s3://{bucket}/contacts/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}},
        }})
    table_arn = f"arn:aws:glue:{reg}:{acct}:table/{db}/contacts"

    role = ctx.unique_name("sim2real-crdim-")
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"Service": "entityresolution.amazonaws.com"}}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="contacts-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": [f"arn:aws:glue:{reg}:{acct}:catalog",
                                             f"arn:aws:glue:{reg}:{acct}:database/{db}", table_arn],
             "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetPartitions", "glue:GetSchema"]},
            {"Effect": "Allow", "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
             "Action": ["s3:GetObject", "s3:ListBucket"]}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="contacts-read"),
                             "NoSuchEntity"))

    mapping = ctx.unique_name("sim2real-crdim-")
    er.create_schema_mapping(schemaName=mapping, tags=mark, mappedInputFields=[
        {"fieldName": "contact_id", "type": "UNIQUE_ID"},
        {"fieldName": "phone", "type": "PHONE_NUMBER", "matchKey": "phone"}])
    ctx.on_cleanup(_teardown(lambda: er.delete_schema_mapping(schemaName=mapping),
                             "ResourceNotFoundException"))

    ns_name = ctx.unique_name("sim2real-crdim-")
    ns_arn = _until_role_usable(lambda: er.create_id_namespace(
        idNamespaceName=ns_name, type="SOURCE", description="contact sources", roleArn=role_arn,
        inputSourceConfig=[{"inputSourceARN": table_arn, "schemaName": mapping}],
        idMappingWorkflowProperties=[{"idMappingType": "RULE_BASED", "ruleBasedProperties": {
            "rules": [{"ruleName": "byphone", "matchingKeys": ["phone"]}],
            "ruleDefinitionTypes": ["SOURCE"], "attributeMatchingModel": "ONE_TO_ONE",
            "recordMatchingModels": ["ONE_SOURCE_TO_ONE_TARGET"]}}],
        tags=mark))["idNamespaceArn"]
    ctx.on_cleanup(_teardown(lambda: er.delete_id_namespace(idNamespaceName=ns_name),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:entityresolution:{re.escape(ctx.region)}:{ctx.account}"
        rf":idnamespace/{re.escape(ns_name)}", ns_arn), "ID namespace ARN has an unexpected form"

    collab_id = cr.create_collaboration(
        name=ctx.unique_name("sim2real-crdim-"), description="dimension column flag",
        members=[], creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="owner", queryLogStatus="DISABLED", tags=mark,
    )["collaboration"]["id"]
    held: list = []
    ctx.on_cleanup(_teardown(lambda: _wind_down(cr, collab_id, held), "ResourceNotFoundException"))
    assert _UUID.fullmatch(collab_id), "collaboration id is not a UUID"

    membership_id = cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags=mark,
    )["membership"]["id"]
    held.append(membership_id)
    assert _UUID.fullmatch(membership_id), "membership id is not a UUID"

    assoc = cr.create_id_namespace_association(
        membershipIdentifier=membership_id, name="targets",
        inputReferenceConfig={"inputReferenceArn": ns_arn, "manageResourcePolicies": True},
        idMappingConfig={"allowUseAsDimensionColumn": True}, tags=mark,
    )["idNamespaceAssociation"]
    assoc_id = assoc["id"]
    ctx.on_cleanup(_teardown(
        lambda: cr.delete_id_namespace_association(
            membershipIdentifier=membership_id, idNamespaceAssociationIdentifier=assoc_id),
        "ResourceNotFoundException"))
    assert _UUID.fullmatch(assoc_id), "association id is not a UUID"
    assert assoc["idMappingConfig"] == {"allowUseAsDimensionColumn": True}, (
        f"the create answered idMappingConfig {assoc.get('idMappingConfig')!r}")

    renamed = cr.update_id_namespace_association(
        membershipIdentifier=membership_id, idNamespaceAssociationIdentifier=assoc_id,
        name="targets-renamed")["idNamespaceAssociation"]
    assert renamed["name"] == "targets-renamed", f"the rename answered {renamed['name']!r}"
    after_rename = _await_flag(cr, membership_id, assoc_id, collab_id, (True, True))
    assert after_rename == (True, True), (
        f"an update without idMappingConfig left the flag at {after_rename!r}, expected (True, True)")

    refused = _refusal(lambda: raw.update_id_namespace_association(
        membershipIdentifier=membership_id, idNamespaceAssociationIdentifier=assoc_id,
        idMappingConfig={}))
    assert refused == ("ValidationException",
                       "The following request parameter is invalid: Value null at "
                       "'idMappingConfig.allowUseAsDimensionColumn' failed to satisfy constraint: "
                       "Member must not be null."), (
        f"an update whose idMappingConfig omits allowUseAsDimensionColumn answered {refused!r}")
    after_refusal = _await_flag(cr, membership_id, assoc_id, collab_id, (True, True))
    assert after_refusal == (True, True), (
        f"the refused update moved the flag to {after_refusal!r}, expected (True, True)")

    lowered = cr.update_id_namespace_association(
        membershipIdentifier=membership_id, idNamespaceAssociationIdentifier=assoc_id,
        idMappingConfig={"allowUseAsDimensionColumn": False})["idNamespaceAssociation"]
    assert lowered["idMappingConfig"] == {"allowUseAsDimensionColumn": False}, (
        f"an explicit false answered {lowered.get('idMappingConfig')!r}")
    after_lower = _await_flag(cr, membership_id, assoc_id, collab_id, (False, False))
    assert after_lower == (False, False), (
        f"after an explicit false the reads show {after_lower!r}, expected (False, False)")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
