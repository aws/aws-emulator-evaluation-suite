"""put-policy-malformed-document-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-policy-malformed-document-rejected"
GROUP = "control-plane"
SERVICES = ["entityresolution"]

_TOKEN = re.compile(r"^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """The (code, message) ``call`` is refused with; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _document(account, arn, sid, actions):
    """Compact policy JSON letting this account's root principal run ``actions`` on ``arn``."""
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": sid,
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                    "Action": actions,
                    "Resource": arn,
                }
            ],
        },
        separators=(",", ":"),
    )


def _input_source(ctx, er):
    """A Glue table over the check's own bucket and a schema mapping naming its columns."""
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    bucket = ctx.unique_name("sim2real-er-rbp-src-").lower()
    location = {}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region != "us-east-1":
        location["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    database = ctx.unique_name("sim2real_er_rbp_db_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException")
    )
    table = "customers"
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": table,
            "TableType": "EXTERNAL_TABLE",
            "StorageDescriptor": {
                "Columns": [{"Name": "record_id", "Type": "string"}, {"Name": "mail", "Type": "string"}],
                "Location": f"s3://{bucket}/customers/",
                "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
                "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
                "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"},
            },
        },
    )
    ctx.on_cleanup(
        _teardown(
            lambda: glue.delete_table(DatabaseName=database, Name=table), "EntityNotFoundException"
        )
    )

    schema_name = ctx.unique_name("sim2real-er-rbp-schema-")
    er.create_schema_mapping(
        schemaName=schema_name,
        mappedInputFields=[
            {"fieldName": "record_id", "type": "UNIQUE_ID"},
            {"fieldName": "mail", "type": "EMAIL_ADDRESS", "matchKey": "contact"},
        ],
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(lambda: er.delete_schema_mapping(schemaName=schema_name), "ResourceNotFoundException")
    )
    return f"arn:aws:glue:{ctx.region}:{ctx.account}:table/{database}/{table}", schema_name, bucket


def _namespace_role(ctx, table_arn, bucket):
    """A role Entity Resolution assumes to read only the check's own table and bucket."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-er-rbp-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "entityresolution.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    database_arn = table_arn.rsplit("/", 1)[0].replace(":table/", ":database/")
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetPartitions"],
                "Resource": [
                    f"arn:aws:glue:{ctx.region}:{ctx.account}:catalog",
                    database_arn,
                    table_arn,
                ],
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="read-input", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="read-input"),
            "NoSuchEntity",
        )
    )
    return role["Role"]["Arn"]


def _create_namespace(er, **request):
    """CreateIdNamespace, retried while a role created moments ago is not yet assumable."""
    for attempt in range(8):
        try:
            return er.create_id_namespace(**request)
        except ClientError as exc:
            # A new IAM role takes seconds to propagate; the refusal names the role meanwhile.
            error = exc.response["Error"]
            propagating = error["Code"] in ("AccessDeniedException", "ValidationException") and (
                "role" in error.get("Message", "").lower()
            )
            if not propagating or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetPolicy returns the arn, document and token PutPolicy returned; a PutPolicy whose
    document is not JSON is refused and leaves that policy and token in place.
    """
    er = ctx.client("entityresolution")
    table_arn, schema_name, bucket = _input_source(ctx, er)
    role_arn = _namespace_role(ctx, table_arn, bucket)
    ns_name = ctx.unique_name("sim2real-er-rbp-")
    created = _create_namespace(
        er,
        idNamespaceName=ns_name,
        type="SOURCE",
        roleArn=role_arn,
        inputSourceConfig=[{"inputSourceARN": table_arn, "schemaName": schema_name}],
        idMappingWorkflowProperties=[
            {
                "idMappingType": "RULE_BASED",
                "ruleBasedProperties": {
                    "attributeMatchingModel": "ONE_TO_ONE",
                    "recordMatchingModels": ["ONE_SOURCE_TO_ONE_TARGET"],
                    "ruleDefinitionTypes": ["SOURCE"],
                    "rules": [{"ruleName": "byEmail", "matchingKeys": ["contact"]}],
                },
            }
        ],
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(lambda: er.delete_id_namespace(idNamespaceName=ns_name), "ResourceNotFoundException")
    )
    arn = created["idNamespaceArn"]
    expected_arn = f"arn:aws:entityresolution:{ctx.region}:{ctx.account}:idnamespace/{ns_name}"
    assert arn == expected_arn, f"CreateIdNamespace returned arn {arn!r}, expected {expected_arn!r}"

    sent = _document(ctx.account, arn, "ReadNamespace", ["entityresolution:GetIdNamespace"])
    # The service stores a one-element Action list as its single string.
    stored = _document(ctx.account, arn, "ReadNamespace", "entityresolution:GetIdNamespace")
    put = er.put_policy(arn=arn, policy=sent)
    assert put["arn"] == arn, f"PutPolicy returned arn {put['arn']!r}, expected {arn!r}"
    assert put["policy"] == stored, f"PutPolicy returned policy {put['policy']!r}, expected {stored!r}"
    token = put["token"]
    assert _TOKEN.match(token), f"PutPolicy returned token {token!r}, expected a UUID"

    read = er.get_policy(arn=arn)
    assert read["arn"] == arn, f"GetPolicy returned arn {read['arn']!r}, expected {arn!r}"
    assert read["policy"] == stored, f"GetPolicy returned policy {read['policy']!r}, expected {stored!r}"
    assert read["token"] == token, (
        f"GetPolicy returned token {read['token']!r}, expected the token PutPolicy returned {token!r}"
    )

    code, message = _refusal(lambda: er.put_policy(arn=arn, policy="{not json", token=token))
    assert (code, message) == ("ValidationException", "Invalid JSON of policy document"), (
        f"a PutPolicy with a non-JSON document was refused with {(code, message)!r}"
    )

    after = er.get_policy(arn=arn)
    assert after["policy"] == stored, f"the refused PutPolicy changed the policy to {after['policy']!r}"
    assert after["token"] == token, (
        f"the refused PutPolicy moved the token from {token!r} to {after['token']!r}"
    )

    wider = _document(
        ctx.account, arn, "ReadAndTag",
        ["entityresolution:GetIdNamespace", "entityresolution:ListTagsForResource"],
    )
    replaced = er.put_policy(arn=arn, policy=wider, token=token)
    assert replaced["policy"] == wider, (
        f"the replacing PutPolicy returned policy {replaced['policy']!r}, expected {wider!r}"
    )
    assert replaced["token"] != token, (
        f"a PutPolicy that replaced the document kept the revision token {token!r}"
    )
    final = er.get_policy(arn=arn)
    assert final["policy"] == wider, (
        f"GetPolicy after the replacing PutPolicy returned {final['policy']!r}, expected {wider!r}"
    )
    assert final["token"] == replaced["token"], (
        f"GetPolicy returned token {final['token']!r}, expected {replaced['token']!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
