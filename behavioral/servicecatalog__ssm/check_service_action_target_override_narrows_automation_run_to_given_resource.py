"""service-action-target-override-narrows-automation-run-to-given-resource."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-action-target-override-narrows-automation-run-to-given-resource"
GROUP = "self-service-actions"
SERVICES = ["servicecatalog", "ssm"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_OPEN_RECORD = ("CREATED", "IN_PROGRESS", "IN_PROGRESS_IN_ERROR")
_LAUNCH_WAIT_S = 420.0
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

# The product holds two String parameters named from the launch's prefix: its physical ids.
_PRODUCT = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Parameters": {"Prefix": {"Type": "String"}},
    "Resources": {"Gauge": {"Type": "AWS::SSM::Parameter", "Properties": {
                      "Name": {"Fn::Sub": "${Prefix}-gauge"}, "Type": "String", "Value": "steady"}},
                  "Dial": {"Type": "AWS::SSM::Parameter", "Properties": {
                      "Name": {"Fn::Sub": "${Prefix}-dial"}, "Type": "String", "Value": "low"}}},
}

# A runbook taking a list of resource names that only pauses, so a run changes nothing.
_RUNBOOK = {
    "schemaVersion": "0.3",
    "description": "Pause briefly for the named resources.",
    "parameters": {"Subjects": {"type": "StringList", "description": "Names of the resources."}},
    "mainSteps": [{"name": "Pause", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}],
}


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


def _budget(ctx, wanted: float) -> float:
    """``wanted`` seconds, capped by what the check's budget still leaves (never under 30 s)."""
    left = ctx.time_left()
    return wanted if left is None else max(30.0, min(wanted, left - 90.0))


def _until(read, done, budget_s: float, what: str):
    """Read every 2 s until ``done(value)``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s:.0f}s: {value!r}")
        time.sleep(2)


def _shaped(value, prefix: str, what: str) -> str:
    """``value`` once it has Service Catalog's id form: ``prefix`` and 13 lowercase alphanumerics."""
    assert isinstance(value, str) and re.fullmatch(prefix + r"-[a-z0-9]{13}", value), (
        f"the {what} id is not a {prefix}- id: length {len(value) if isinstance(value, str) else 0}")
    return value


# CreateProduct's answers while the new role's S3 read or CloudFormation grant propagates.
_NOT_YET = (r"Invalid templateBody\. Please make sure that your template is valid",
            r"User: \S+ is not authorized to perform: cloudformation:ValidateTemplate because no "
            r"identity-based policy allows the cloudformation:ValidateTemplate action.*")


def _until_readable(create, attempts: int = 10):
    """``create()`` once the new role's template read and validation have propagated; until then
    CreateProduct answers InvalidParametersException with one of the messages above."""
    for attempt in range(attempts):
        try:
            return create()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParametersException" or attempt == attempts - 1 \
                    or not any(re.fullmatch(m, err["Message"], re.S) for m in _NOT_YET):
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("CreateProduct never ran")


def _launcher(ctx):
    """A role of the check's own that may build and launch products; its client and ARN."""
    iam, sts = ctx.client("iam"), ctx.client("sts")
    role = ctx.unique_name("sim2real-xsvc-scact-")[:64]
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]})
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust, Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": "*",
         "Action": ["servicecatalog:*", "cloudformation:*", "ssm:*", "s3:GetObject"]},
        {"Effect": "Allow", "Action": "iam:GetRole", "Resource": arn}]})
    iam.put_role_policy(RoleName=role, PolicyName="launch", PolicyDocument=grant)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="launch"),
                             "NoSuchEntity"))
    for attempt in range(10):  # a new role becomes assumable once IAM has propagated it
        try:
            creds = sts.assume_role(RoleArn=arn, RoleSessionName="operator")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    sc = ctx.client("servicecatalog", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})
    for attempt in range(10):  # the inline policy reaches the session on its own clock
        try:
            sc.list_portfolios()
            return sc, arn
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDeniedException",
                                                     "UnrecognizedClientException") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the launcher role never became usable")


def _template_url(ctx) -> str:
    """The product template in a bucket of the check's own; the object URL a product loads."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-scact-").lower()
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)

    def drop_bucket():
        for item in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    ctx.on_cleanup(_teardown(drop_bucket, "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="gauge.json", Body=json.dumps(_PRODUCT).encode())
    return ctx.s3_object_url(f"https://{bucket}.s3.{ctx.region}.amazonaws.com/gauge.json",
                             bucket, "gauge.json")


def _gone(sc, pp_id: str) -> bool:
    """True once DescribeProvisionedProduct answers not-found for ``pp_id``."""
    try:
        sc.describe_provisioned_product(Id=pp_id)
        return False
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise


def _terminator(ctx, sc, pp_id: str):
    """A cleanup terminating the provisioned product unless it is already gone, then waiting."""

    def terminate() -> None:
        if _gone(sc, pp_id):
            return
        _until(lambda: sc.describe_provisioned_product(Id=pp_id)["ProvisionedProductDetail"]
               ["Status"], lambda s: s != "UNDER_CHANGE", _budget(ctx, _LAUNCH_WAIT_S),
               "the provisioned product before its termination")
        try:
            sc.terminate_provisioned_product(ProvisionedProductId=pp_id,
                                             TerminateToken=uuid.uuid4().hex)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _until(lambda: _gone(sc, pp_id), bool, _budget(ctx, _LAUNCH_WAIT_S),
               "the provisioned product's termination")

    return terminate


@tags("axis:happy-path", "cap:c3", "plane:control")
def run(ctx) -> None:
    """A self-service action's TARGET parameter reaches its Automation run as every resource the
    provisioned product launched by default, and as only the one resource the caller names when
    Parameters overrides it; both execution records and both runs succeed.

    Reference: https://docs.aws.amazon.com/servicecatalog/latest/APIReference/API_ExecuteProvisionedProductServiceAction.html
    """
    sc, operator = _launcher(ctx)
    ssm = ctx.client("ssm")
    url = _template_url(ctx)

    made = _until_readable(lambda: sc.create_product(
        Name=ctx.unique_name("sim2real-xsvc-scact-prod-"), Owner="sim2real", Tags=_LABEL,
        ProductType="CLOUD_FORMATION_TEMPLATE", IdempotencyToken=uuid.uuid4().hex,
        ProvisioningArtifactParameters={"Name": "first", "Type": "CLOUD_FORMATION_TEMPLATE",
                                        "Info": {"LoadTemplateFromURL": url}}))
    product = made["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
    ctx.on_cleanup(_teardown(lambda: sc.delete_product(Id=product), "ResourceNotFoundException"))
    _shaped(product, "prod", "product")
    artifact = _shaped(made["ProvisioningArtifactDetail"]["Id"], "pa", "provisioning artifact")
    portfolio = sc.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-xsvc-scact-pf-"), ProviderName="sim2real",
        Tags=_LABEL, IdempotencyToken=uuid.uuid4().hex)["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda: sc.delete_portfolio(Id=portfolio),
                             "ResourceNotFoundException"))
    _shaped(portfolio, "port", "portfolio")
    sc.associate_product_with_portfolio(ProductId=product, PortfolioId=portfolio)
    ctx.on_cleanup(_teardown(lambda: sc.disassociate_product_from_portfolio(
        ProductId=product, PortfolioId=portfolio), "ResourceNotFoundException"))
    sc.associate_principal_with_portfolio(PortfolioId=portfolio, PrincipalARN=operator,
                                          PrincipalType="IAM")
    ctx.on_cleanup(_teardown(lambda: sc.disassociate_principal_from_portfolio(
        PortfolioId=portfolio, PrincipalARN=operator), "ResourceNotFoundException"))

    runbook = ctx.unique_name("sim2real-xsvc-scact-doc-")
    ssm.create_document(Name=runbook, DocumentType="Automation", DocumentFormat="JSON",
                        TargetType="/AWS::SSM::Parameter", Content=json.dumps(_RUNBOOK),
                        Tags=_LABEL)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=runbook), "InvalidDocument"))
    action = sc.create_service_action(
        Name=ctx.unique_name("sim2real-xsvc-scact-act-"), DefinitionType="SSM_AUTOMATION",
        Definition={"Name": runbook, "Version": "1",
                    "Parameters": json.dumps([{"Name": "Subjects", "Type": "TARGET"}])},
        IdempotencyToken=uuid.uuid4().hex)["ServiceActionDetail"]["ServiceActionSummary"]["Id"]
    ctx.on_cleanup(_teardown(lambda: sc.delete_service_action(Id=action),
                             "ResourceNotFoundException"))
    _shaped(action, "act", "service action")
    sc.associate_service_action_with_provisioning_artifact(
        ProductId=product, ProvisioningArtifactId=artifact, ServiceActionId=action)
    ctx.on_cleanup(_teardown(lambda: sc.disassociate_service_action_from_provisioning_artifact(
        ProductId=product, ProvisioningArtifactId=artifact, ServiceActionId=action),
        "ResourceNotFoundException"))

    def paths():
        try:
            return sc.list_launch_paths(ProductId=product).get("LaunchPathSummaries", [])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return []
    path = _until(paths, bool, _budget(ctx, 120.0), "the product's launch path")[0]["Id"]
    _shaped(path, r"lpv\d+", "launch path")

    prefix = ctx.unique_name("sim2real-xsvc-scact-p-")
    launch = sc.provision_product(
        ProductId=product, ProvisioningArtifactId=artifact, PathId=path, Tags=_LABEL,
        ProvisioningParameters=[{"Key": "Prefix", "Value": prefix}],
        ProvisionedProductName=ctx.unique_name("sim2real-xsvc-scact-pp-"),
        ProvisionToken=uuid.uuid4().hex)["RecordDetail"]
    pp = launch["ProvisionedProductId"]
    ctx.on_cleanup(_terminator(ctx, sc, pp))
    _shaped(pp, "pp", "provisioned product")
    _shaped(launch["RecordId"], "rec", "launch record")
    settled = _until(lambda: sc.describe_record(Id=launch["RecordId"]),
                     lambda r: r["RecordDetail"]["Status"] not in _OPEN_RECORD,
                     _budget(ctx, _LAUNCH_WAIT_S), "the launch record")
    assert settled["RecordDetail"]["Status"] == "SUCCEEDED", (
        f"the launch ended {settled['RecordDetail']['Status']!r}: "
        f"{settled['RecordDetail'].get('RecordErrors')!r}")

    # The launch wrote both parameters into Parameter Store under the names the prefix gives.
    names = {"Gauge": f"{prefix}-gauge", "Dial": f"{prefix}-dial"}
    stored = ssm.get_parameters(Names=sorted(names.values()))
    values = {p["Name"]: p["Value"] for p in stored["Parameters"]}
    assert values == {names["Gauge"]: "steady", names["Dial"]: "low"}, (
        f"Parameter Store holds {len(values)} of the launched parameters; missing "
        f"{len(stored.get('InvalidParameters', []))}")
    chosen = names["Dial"]

    def execute(**extra):
        """Run the action on the provisioned product; return its settled record."""
        rec = sc.execute_provisioned_product_service_action(
            ProvisionedProductId=pp, ServiceActionId=action, ExecuteToken=uuid.uuid4().hex,
            **extra)["RecordDetail"]
        assert (rec["RecordType"], rec["ProvisionedProductId"]) == (
            "EXECUTE_PROVISIONED_PRODUCT_ACTION", pp), (
            f"the execution opened a {rec['RecordType']!r} record for the provisioned product: "
            f"{rec['ProvisionedProductId'] == pp!r}")
        _shaped(rec["RecordId"], "rec", "execution record")
        return _until(lambda: sc.describe_record(Id=rec["RecordId"])["RecordDetail"],
                      lambda r: r["Status"] not in _OPEN_RECORD,
                      _budget(ctx, 300.0), "the action's execution record")

    # What a run handed the runbook, read from Systems Manager's own executions.
    def runs() -> set:
        found, token = set(), None
        while True:
            page = ssm.describe_automation_executions(
                Filters=[{"Key": "DocumentNamePrefix", "Values": [runbook]}],
                **({"NextToken": token} if token else {}))
            found |= {e["AutomationExecutionId"]
                      for e in page.get("AutomationExecutionMetadataList", [])
                      if e.get("DocumentName") == runbook}
            token = page.get("NextToken")
            if not token:
                return found

    def started_by(call, before: set) -> dict:
        """The one Automation execution ``call`` started beyond ``before``, once it has finished."""
        record = call()
        assert record["Status"] == "SUCCEEDED", (
            f"the execution record ended {record['Status']!r}: {record.get('RecordErrors')!r}")
        new = _until(lambda: runs() - before, bool, _budget(ctx, 120.0),
                     "the runbook execution the action started")
        assert len(new) == 1, f"one action execution started {len(new)} runbook executions"
        (run_id,) = new
        assert re.fullmatch(_UUID, run_id), (
            f"the Automation execution id is not a UUID: length {len(run_id)}")
        done = _until(lambda: ssm.get_automation_execution(
            AutomationExecutionId=run_id)["AutomationExecution"],
            lambda e: e["AutomationExecutionStatus"] not in ("Pending", "InProgress", "Waiting"),
            _budget(ctx, 120.0), "the runbook execution finishing")
        assert done["AutomationExecutionStatus"] == "Success", (
            f"the runbook execution ended {done['AutomationExecutionStatus']!r}")
        return done

    # With no Parameters the TARGET defaults to every resource of the product; a value naming one
    # of them overrides the default. Each run settles before the next starts, so each new
    # execution belongs to the call just made.
    assert runs() == set(), "the runbook has executions before the action ran"
    default = started_by(execute, set())
    seen = runs()
    assert seen == {default["AutomationExecutionId"]}, (
        f"after the default call the runbook has {len(seen)} executions, want only its own")
    got = sorted(default["Parameters"].get("Subjects", []))
    assert got == sorted(names.values()), (
        f"the default run handed {len(got)} subjects, equal to both launched parameters: "
        f"{set(got) == set(names.values())!r}")
    override = started_by(lambda: execute(Parameters={"Subjects": [chosen]}), seen)
    got = override["Parameters"].get("Subjects", [])
    assert got == [chosen], (
        f"the overriding run handed {len(got)} subjects, equal to the chosen one only: "
        f"{got == [chosen]!r}")
    status = sc.describe_provisioned_product(Id=pp)["ProvisionedProductDetail"]["Status"]
    assert status == "AVAILABLE", f"after both runs the provisioned product is {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
