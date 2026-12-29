"""get-match-id-off-pattern-workflow-name-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-match-id-off-pattern-workflow-name-rejected"
GROUP = "matching"
SERVICES = ["entityresolution"]

_SIMPLE = {"resolutionType": "RULE_MATCHING", "ruleBasedProperties": {
    "attributeMatchingModel": "ONE_TO_ONE", "matchPurpose": "IDENTIFIER_GENERATION",
    "rules": [{"ruleName": "emailKey", "matchingKeys": ["email"]}]}}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetMatchId refuses a workflowName outside [a-zA-Z_0-9-]* with ValidationException before any
    lookup, while the legal name of the same workflow returns the record's generated match id.
    """
    er = ctx.client("entityresolution")
    src = _people_source(ctx)
    workflow = ctx.unique_name("sim2real-er-lookup-")
    _create_workflow(ctx, er, _workflow_request(
        src, workflow, _SIMPLE, incrementalRunConfig={"incrementalRunType": "IMMEDIATE"}))
    made = _generate(er, workflow, src["source_arn"], "guest-1", "sam@example.com")
    match_id = made["matchGroups"][0]["matchId"]
    assert re.fullmatch(r"[0-9a-f]{32}", match_id), f"match id {match_id!r} is not 32 hex digits"

    record = {"email": "sam@example.com", "name": "Jane Doe"}
    found = er.get_match_id(workflowName=workflow, record=record)
    assert found.get("matchId") == match_id, (
        f"GetMatchId by the legal name returned {found.get('matchId')!r}, expected {match_id!r}")

    # Off-pattern neighbours of the same name: one punctuation character swapped in.
    for bad in (workflow.replace("-", ".", 1), workflow.replace("-", "!", 1)):
        code, message = _refusal(lambda b=bad: er.get_match_id(workflowName=b, record=record))
        expected = (
            f"1 validation error detected: Value '{bad}' at 'workflowName' failed to satisfy "
            "constraint: Member must satisfy regular expression pattern: [a-zA-Z_0-9-]*")
        assert (code, message) == ("ValidationException", expected), (
            f"GetMatchId with workflowName {bad!r} gave {(code, message)!r}")

    again = er.get_match_id(workflowName=workflow, record=record)
    assert again.get("matchId") == match_id, (
        f"after the refusals the legal name returned {again.get('matchId')!r}, expected {match_id!r}")


def _ignore_missing(undo, *codes):
    """A teardown that treats only the resource's not-found codes as already gone."""

    def _undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _undo


def _drop_bucket(s3, bucket):
    token = None
    while True:
        args = {"Bucket": bucket, **({"ContinuationToken": token} if token else {})}
        page = s3.list_objects_v2(**args)
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        token = page.get("NextContinuationToken")
        if not token:
            break
    s3.delete_bucket(Bucket=bucket)


def _drop_workflow(er, name):
    """Delete the workflow and wait until a read no longer finds it."""
    er.delete_matching_workflow(workflowName=name)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            er.get_matching_workflow(workflowName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"matching workflow {name!r} still readable 60 s after its delete")


def _people_source(ctx):
    """A bucket, a Glue table over it, a role Entity Resolution assumes and a schema mapping."""
    s3, iam, glue = ctx.client("s3"), ctx.client("iam"), ctx.client("glue")
    er = ctx.client("entityresolution")
    bucket = ctx.unique_name("sim2real-er-data-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_ignore_missing(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-er-svc-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "entityresolution.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetPartitions"],
         "Resource": "*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="read-source", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_ignore_missing(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-source"), "NoSuchEntity"))

    database = ctx.unique_name("sim2real_er_src_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_ignore_missing(
        lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    glue.create_table(DatabaseName=database, TableInput={
        "Name": "people", "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {
            "Columns": [{"Name": c, "Type": "string"} for c in ("id", "email", "name")],
            "Location": f"s3://{bucket}/people/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.OpenCSVSerde"}}})
    ctx.on_cleanup(_ignore_missing(
        lambda: glue.delete_table(DatabaseName=database, Name="people"), "EntityNotFoundException"))
    source_arn = f"arn:aws:glue:{ctx.region}:{ctx.account}:table/{database}/people"

    schema = ctx.unique_name("sim2real-er-people-")
    er.create_schema_mapping(schemaName=schema, mappedInputFields=[
        {"fieldName": "id", "type": "UNIQUE_ID"},
        {"fieldName": "email", "type": "EMAIL_ADDRESS", "matchKey": "email"},
        {"fieldName": "name", "type": "NAME", "matchKey": "name"}], tags={"sim2real": CHECK})
    ctx.on_cleanup(_ignore_missing(
        lambda: er.delete_schema_mapping(schemaName=schema), "ResourceNotFoundException"))
    return {"bucket": bucket, "role_arn": role_arn, "source_arn": source_arn, "schema": schema}


def _workflow_request(src, name, techniques, **extra):
    return dict(
        workflowName=name,
        inputSourceConfig=[{"inputSourceARN": src["source_arn"], "schemaName": src["schema"]}],
        outputSourceConfig=[{"outputS3Path": f"s3://{src['bucket']}/matches/{name}",
                             "output": [{"name": "email"}, {"name": "name"}]}],
        resolutionTechniques=techniques, roleArn=src["role_arn"], tags={"sim2real": CHECK},
        **extra)


def _create_workflow(ctx, er, request):
    """Create the workflow, retrying while the new role or table is not yet visible to the service."""
    name = request["workflowName"]
    for attempt in range(10):
        try:
            created = er.create_matching_workflow(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            waiting = err["Code"] == "AccessDeniedException" or (
                err["Code"] == "ValidationException"
                and any(w in err.get("Message", "").lower() for w in ("role", "glue")))
            if not waiting or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
            continue
        ctx.on_cleanup(_ignore_missing(lambda n=name: _drop_workflow(er, n),
                                       "ResourceNotFoundException"))
        return created
    raise AssertionError(f"workflow {name!r} was never created")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _generate(er, workflow, source_arn, unique_id, email):
    """GenerateMatchId for one record, retrying while the workflow's new role is not yet usable."""
    for attempt in range(8):
        try:
            return er.generate_match_id(workflowName=workflow, records=[{
                "inputSourceARN": source_arn, "uniqueId": unique_id,
                "recordAttributeMap": {"email": email, "name": "Jane Doe"}}])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError("GenerateMatchId never answered")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
