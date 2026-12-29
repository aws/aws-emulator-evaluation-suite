"""aggregation-threshold-added-to-job-table-blocks-next-job-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'aggregation-threshold-added-to-job-table-blocks-next-job-rejected'
GROUP = 'protected-jobs'
SERVICES = ['cleanrooms', 'glue', 'iam', 's3']

_UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_ENDED = {"SUCCESS", "FAILED", "CANCELLED"}
_SHOPS = "shopper,basket\nu1,7\nu2,3\nu1,4\nu3,9\n"
_PROGRAM = (
    "def entrypoint(context):\n"
    "    rows = context['referencedTables']['baskets']\n"
    "    return {'results': {'shoppers': rows.select('shopper').distinct()}}\n"
)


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


def _denied(call) -> tuple:
    """The ``(code, message)`` pair ``call`` is refused with; acceptance raises with the answer."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the request was accepted: {reply!r}")


def _after_iam(call):
    """Retry ``call`` while a just-created role is not yet usable by Clean Rooms."""
    wait = 2.0
    for n in range(1, 10):
        try:
            return call()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            words = exc.response["Error"].get("Message", "").lower()
            propagating = code in ("ValidationException", "AccessDeniedException") and any(
                w in words for w in ("role", "assume", "bucket"))
            if not propagating or n == 9:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 20.0)
    raise AssertionError("unreachable")


def _script_readable(call):
    """Retry ``call`` while the job's role cannot yet read the template script (IAM propagation)."""
    unreadable = ("One or more artifact locations are invalid or inaccessible. Verify the "
                  "locations and your permissions, then try again.")
    wait = 2.0
    for n in range(1, 10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or err.get("Message") != unreadable or n == 9:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 20.0)
    raise AssertionError("unreachable")


def _empty_and_drop(s3, bucket: str) -> None:
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
    for page in pages:
        items = page.get("Versions", []) + page.get("DeleteMarkers", [])
        if not items:
            continue
        out = s3.delete_objects(Bucket=bucket, Delete={
            "Objects": [{"Key": i["Key"], "VersionId": i["VersionId"]} for i in items],
            "Quiet": True})
        assert not out.get("Errors"), f"could not delete objects: {out['Errors']!r}"
    s3.delete_bucket(Bucket=bucket)


def _close_collaboration(cr, collab_id: str, members: list) -> None:
    """Delete the collaboration, then each creator membership once it has left ACTIVE."""
    cr.delete_collaboration(collaborationIdentifier=collab_id)
    for mid in members:
        limit = time.monotonic() + 60
        while True:
            try:
                status = cr.get_membership(membershipIdentifier=mid)["membership"]["status"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
                status = None
            if status != "ACTIVE":
                break
            assert time.monotonic() < limit, "membership still ACTIVE after the collaboration went"
            time.sleep(2)
        if status is not None:
            _teardown(lambda m=mid: cr.delete_membership(membershipIdentifier=m),
                      "ResourceNotFoundException")()


def _settle(ctx, cr, membership_id: str, job_id: str) -> str:
    """Ask a live job to cancel and return the terminal status it reaches."""
    left = ctx.time_left()
    span = 600.0 if left is None else max(60.0, min(600.0, left - 30.0))
    limit = time.monotonic() + span
    cancel_sent = False
    while True:
        status = cr.get_protected_job(membershipIdentifier=membership_id,
                                      protectedJobIdentifier=job_id)["protectedJob"]["status"]
        if status in _ENDED:
            return status
        if not cancel_sent and status != "CANCELLING":
            cr.update_protected_job(membershipIdentifier=membership_id,
                                    protectedJobIdentifier=job_id, targetStatus="CANCELLED")
            cancel_sent = True
        assert time.monotonic() < limit, f"job never ended within {span:.0f}s; last {status!r}"
        time.sleep(2)


def _jobs_of(cr, membership_id: str) -> set:
    found = set()
    for page in cr.get_paginator("list_protected_jobs").paginate(membershipIdentifier=membership_id):
        found.update(j["id"] for j in page["protectedJobs"])
    return found


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A job runs on a table whose rule allows any query and any job; once the rule gains an
    aggregation threshold, the next StartProtectedJob is refused with ValidationException.

    Reference: https://docs.aws.amazon.com/clean-rooms/latest/userguide/custom-considerations.html
    """
    cr = ctx.client("cleanrooms")
    s3 = ctx.client("s3")
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    me = ctx.account
    where = ctx.region
    label = {"sim2real": CHECK}

    store = ctx.unique_name("sim2real-craggr-").lower()
    catalog_db = ctx.unique_name("sim2real_craggr_").replace("-", "_").lower()
    runner_role = ctx.unique_name("sim2real-craggr-")

    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "cleanrooms.amazonaws.com"},
        "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:SourceAccount": me}}}]}
    runner_arn = iam.create_role(
        RoleName=runner_role, AssumeRolePolicyDocument=json.dumps(assume),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=runner_role), "NoSuchEntity"))
    assert runner_arn.endswith(f":iam::{me}:role/{runner_role}"), "the new role's ARN has another form"
    reach = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": [
            f"arn:aws:glue:{where}:{me}:catalog",
            f"arn:aws:glue:{where}:{me}:database/{catalog_db}",
            f"arn:aws:glue:{where}:{me}:table/{catalog_db}/baskets"],
         "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetTables", "glue:GetPartition",
                    "glue:GetPartitions", "glue:BatchGetPartition"]},
        {"Effect": "Allow", "Resource": f"arn:aws:s3:::{store}",
         "Action": ["s3:GetBucketLocation", "s3:ListBucket"]},
        {"Effect": "Allow", "Resource": [f"arn:aws:s3:::{store}/rows/*", f"arn:aws:s3:::{store}/code/*"],
         "Action": ["s3:GetObject", "s3:GetObjectVersion"]},
        {"Effect": "Allow", "Resource": f"arn:aws:s3:::{store}/out/*", "Action": ["s3:PutObject"]},
    ]}
    iam.put_role_policy(RoleName=runner_role, PolicyName="baskets-access",
                        PolicyDocument=json.dumps(reach))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=runner_role, PolicyName="baskets-access"),
        "NoSuchEntity"))

    # S3 refuses a LocationConstraint naming us-east-1.
    if where == "us-east-1":
        s3.create_bucket(Bucket=store)
    else:
        s3.create_bucket(Bucket=store, CreateBucketConfiguration={"LocationConstraint": where})
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop(s3, store), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=store, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=store, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket=store, Key="rows/baskets.csv", Body=_SHOPS.encode())
    s3.put_object(Bucket=store, Key="code/shoppers.py", Body=_PROGRAM.encode(),
                  ChecksumAlgorithm="SHA256")

    glue.create_database(DatabaseInput={"Name": catalog_db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=catalog_db), "EntityNotFoundException"))
    glue.create_table(DatabaseName=catalog_db, TableInput={
        "Name": "baskets", "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv", "skip.header.line.count": "1"},
        "StorageDescriptor": {
            "Location": f"s3://{store}/rows/",
            "Columns": [{"Name": "shopper", "Type": "string"}, {"Name": "basket", "Type": "int"}],
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"Parameters": {"field.delim": ","},
                          "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"},
        },
    })

    payer = {"queryCompute": {"isResponsible": True}, "jobCompute": {"isResponsible": True}}
    collab = cr.create_collaboration(
        name=ctx.unique_name("sim2real-craggr-"), description="threshold added after a job",
        members=[], creatorDisplayName="owner",
        creatorMemberAbilities=["CAN_QUERY", "CAN_RUN_JOB", "CAN_RECEIVE_RESULTS"],
        creatorPaymentConfiguration=payer, analyticsEngine="SPARK",
        queryLogStatus="DISABLED", jobLogStatus="DISABLED", tags=label,
    )["collaboration"]
    members: list = []
    ctx.on_cleanup(_teardown(lambda c=collab["id"]: _close_collaboration(cr, c, members),
                             "ResourceNotFoundException"))
    assert _UUID.fullmatch(collab["id"]), "collaboration id is not a UUID"

    membership = _after_iam(lambda: cr.create_membership(
        collaborationIdentifier=collab["id"], paymentConfiguration=payer,
        queryLogStatus="DISABLED", jobLogStatus="DISABLED",
        defaultJobResultConfiguration={"roleArn": runner_arn, "outputConfiguration": {
            "s3": {"bucket": store, "keyPrefix": "out", "resultFormat": "CSV"}}},
        tags=label,
    ))["membership"]
    members.append(membership["id"])
    mid = membership["id"]
    assert _UUID.fullmatch(mid), "membership id is not a UUID"

    tpl = _after_iam(lambda: cr.create_analysis_template(
        membershipIdentifier=mid, name="shoppers", format="PYSPARK_2_0",
        schema={"referencedTables": ["baskets"]},
        source={"artifacts": {"roleArn": runner_arn, "entryPoint": {
            "location": {"bucket": store, "key": "code/shoppers.py"}}}},
        tags=label,
    ))["analysisTemplate"]
    ctx.on_cleanup(_teardown(
        lambda t=tpl["id"]: cr.delete_analysis_template(membershipIdentifier=mid,
                                                        analysisTemplateIdentifier=t),
        "ResourceNotFoundException"))
    assert tpl["arn"].endswith(f":{me}:membership/{mid}/analysistemplate/{tpl['id']}"), (
        "analysis template ARN does not name its membership and id")

    ct = cr.create_configured_table(
        name=ctx.unique_name("sim2real-craggr-"), analysisMethod="MULTIPLE",
        selectedAnalysisMethods=["DIRECT_QUERY", "DIRECT_JOB"],
        tableReference={"glue": {"databaseName": catalog_db, "tableName": "baskets"}},
        allowedColumns=["shopper", "basket"], tags=label,
    )["configuredTable"]
    ctx.on_cleanup(_teardown(
        lambda c=ct["id"]: cr.delete_configured_table(configuredTableIdentifier=c),
        "ResourceNotFoundException"))
    assert _UUID.fullmatch(ct["id"]), "configured table id is not a UUID"

    base = {"allowedAnalyses": ["ANY_QUERY", "ANY_JOB"], "allowedAnalysisProviders": [me]}
    cr.create_configured_table_analysis_rule(
        configuredTableIdentifier=ct["id"], analysisRuleType="CUSTOM",
        analysisRulePolicy={"v1": {"custom": base}})

    link = _after_iam(lambda: cr.create_configured_table_association(
        name="baskets", membershipIdentifier=mid, configuredTableIdentifier=ct["id"],
        roleArn=runner_arn, tags=label,
    ))["configuredTableAssociation"]
    ctx.on_cleanup(_teardown(
        lambda a=link["id"]: cr.delete_configured_table_association(
            membershipIdentifier=mid, configuredTableAssociationIdentifier=a),
        "ResourceNotFoundException"))

    launched: list = []
    ctx.on_cleanup(lambda: [_settle(ctx, cr, mid, j) for j in launched])

    def launch():
        job = cr.start_protected_job(
            type="PYSPARK", membershipIdentifier=mid,
            jobParameters={"analysisTemplateArn": tpl["arn"]},
            computeConfiguration={"worker": {"type": "CR.1X", "number": 4}})["protectedJob"]
        launched.append(job["id"])
        return job

    first = _script_readable(launch)
    assert _UUID.fullmatch(first["id"]), "the accepted job's id is not a UUID"
    assert first["status"] in ("SUBMITTED", "STARTED", "SUCCESS"), (
        f"the job started under the plain rule reports {first['status']!r}")
    ended = _settle(ctx, cr, mid, first["id"])
    assert ended in _ENDED, f"the first job ended as {ended!r}"

    threshold = {"identityColumns": ["shopper"], "minimumIdentityCount": 2,
                 "type": "COUNT_DISTINCT", "allowedAggregateExpressionType": "COLUMNS_ONLY"}
    cr.update_configured_table_analysis_rule(
        configuredTableIdentifier=ct["id"], analysisRuleType="CUSTOM",
        analysisRulePolicy={"v1": {"custom": {**base, "aggregationThresholds": [threshold]}}})
    until_rule = time.monotonic() + 30
    while True:
        stored = cr.get_configured_table_analysis_rule(
            configuredTableIdentifier=ct["id"], analysisRuleType="CUSTOM"
        )["analysisRule"]["policy"]["v1"]["custom"]
        kept = stored.get("aggregationThresholds") or [{}]
        if kept != [{}] or time.monotonic() > until_rule:
            break
        time.sleep(2)
    assert (kept[0].get("identityColumns"), kept[0].get("minimumIdentityCount")) == (["shopper"], 2), (
        f"the updated rule holds aggregationThresholds {stored.get('aggregationThresholds')!r}")

    control = "aggregationThresholds"
    answer = _denied(lambda: _script_readable(launch))
    assert answer == ("ValidationException",
                      f"The job can't be processed because the PySpark analysis templates don't "
                      f"support {control} settings. Remove {control} from the referenced tables "
                      f"and try again."), (
        f"StartProtectedJob after the threshold was added answered {answer!r}")

    jobs = _jobs_of(cr, mid)
    until = time.monotonic() + 60
    while True:
        if first["id"] in jobs or time.monotonic() > until:
            break
        time.sleep(2)
        jobs = _jobs_of(cr, mid)
    assert jobs == {first["id"]}, (
        f"ListProtectedJobs holds {len(jobs)} job(s); only the job from before the threshold belongs")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
