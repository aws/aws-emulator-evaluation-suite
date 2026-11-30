"""service-action-rejected-while-provisioned-product-under-change."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-action-rejected-while-provisioned-product-under-change"
GROUP = "service-actions"
SERVICES = ["servicecatalog"]

# The runbook targets the template's one resource type, which Service Catalog resolves TARGET from.
# The stack holds at Gate until the check signals it, so the provisioned product stays
# UNDER_CHANGE for exactly as long as the check needs.
_HELD_STACK = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {
        "Gate": {
            "Type": "AWS::CloudFormation::WaitCondition",
            "CreationPolicy": {"ResourceSignal": {"Count": 1, "Timeout": "PT20M"}},
        }
    },
}

_RUNBOOK = {
    "schemaVersion": "0.3",
    "description": "Records one note and finishes.",
    "parameters": {"Note": {"type": "String", "default": "unset"}},
    "mainSteps": [{"name": "rest", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}],
}

_SETTLED_OUT = ("UNDER_CHANGE", "PLAN_IN_PROGRESS")


def _guarded(undo, *gone_codes):
    """A teardown that treats only the resource's own not-found codes as already deleted."""
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return call


def _refusal(fn):
    """The (code, message) a call is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _wait_for(read, ready, label, *, budget_s):
    """Poll ``read`` until ``ready`` holds for its value; fail naming the last value seen."""
    stop = time.monotonic() + budget_s
    while True:
        seen = read()
        if ready(seen):
            return seen
        assert time.monotonic() < stop, f"{label} not reached within {budget_s}s; last read {seen!r}"
        time.sleep(2)


def _purge_bucket(s3, bucket):
    listing = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    for item in listing:
        s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _consumer(ctx):
    """A role the check owns that browses and launches the catalog, and its signed client."""
    iam, sts = ctx.client("iam"), ctx.client("sts")
    role = ctx.unique_name("sim2real-sc-consumer-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    rights = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": "*", "Action": [
            "servicecatalog:*", "cloudformation:*", "s3:GetObject",
            "ssm:StartAutomationExecution", "ssm:GetAutomationExecution", "ssm:DescribeDocument"]},
        {"Effect": "Allow", "Action": "iam:GetRole", "Resource": role_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="consumer", PolicyDocument=json.dumps(rights))
    ctx.on_cleanup(_guarded(lambda: iam.delete_role_policy(RoleName=role, PolicyName="consumer"),
                            "NoSuchEntity"))
    # IAM propagation exposes nothing to poll, so the first uses retry AccessDenied with backoff.
    for attempt in range(10):
        try:
            keys = sts.assume_role(RoleArn=role_arn, RoleSessionName="consumer")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    sc = ctx.client("servicecatalog", creds={
        "aws_access_key_id": keys["AccessKeyId"], "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"]})
    for attempt in range(10):
        try:
            sc.list_accepted_portfolio_shares()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    return sc, role_arn


def _record_types(sc, pp_id):
    """(RecordId, RecordType) of every record Service Catalog keeps for one provisioned product."""
    found, token = [], None
    while True:
        kw = {"SearchFilter": {"Key": "provisionedproduct", "Value": pp_id}, "PageSize": 20}
        if token:
            kw["PageToken"] = token
        page = sc.list_record_history(**kw)
        found += [(r["RecordId"], r["RecordType"]) for r in page.get("RecordDetails", [])]
        token = page.get("NextPageToken")
        if not token:
            return sorted(found)


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A self-service action is refused while its provisioned product is UNDER_CHANGE and records
    nothing; once the product is AVAILABLE the same request runs the Automation runbook to success.
    """
    s3, ssm, cfn = ctx.client("s3"), ctx.client("ssm"), ctx.client("cloudformation")
    sc, consumer_arn = _consumer(ctx)

    bucket = ctx.unique_name("sim2real-sc-held-")
    made = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        made["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**made)
    ctx.on_cleanup(_guarded(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="held.json", Body=json.dumps(_HELD_STACK).encode())
    template_url = ctx.s3_object_url(
        f"https://s3.{ctx.region}.amazonaws.com/{bucket}/held.json", bucket, "held.json")

    product = sc.create_product(
        Name=ctx.unique_name("sim2real-sc-held-prod-"), Owner="sim2real",
        ProductType="CLOUD_FORMATION_TEMPLATE", IdempotencyToken=uuid.uuid4().hex,
        ProvisioningArtifactParameters={"Name": "held", "Type": "CLOUD_FORMATION_TEMPLATE",
                                        "Info": {"LoadTemplateFromURL": template_url}},
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    product_id = product["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
    artifact_id = product["ProvisioningArtifactDetail"]["Id"]
    ctx.on_cleanup(_guarded(lambda: sc.delete_product(Id=product_id), "ResourceNotFoundException"))

    portfolio_id = sc.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-sc-held-pf-"), ProviderName="sim2real",
        IdempotencyToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}])["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_guarded(lambda: sc.delete_portfolio(Id=portfolio_id), "ResourceNotFoundException"))
    sc.associate_product_with_portfolio(ProductId=product_id, PortfolioId=portfolio_id)
    ctx.on_cleanup(_guarded(lambda: sc.disassociate_product_from_portfolio(
        ProductId=product_id, PortfolioId=portfolio_id), "ResourceNotFoundException"))
    sc.associate_principal_with_portfolio(
        PortfolioId=portfolio_id, PrincipalARN=consumer_arn, PrincipalType="IAM")
    ctx.on_cleanup(_guarded(lambda: sc.disassociate_principal_from_portfolio(
        PortfolioId=portfolio_id, PrincipalARN=consumer_arn), "ResourceNotFoundException"))
    path_id = _wait_for(lambda: sc.list_launch_paths(ProductId=product_id)["LaunchPathSummaries"],
                        bool, "a launch path for the consumer", budget_s=120)[0]["Id"]

    runbook = ctx.unique_name("sim2real-sc-runbook-")
    ssm.create_document(Name=runbook, DocumentType="Automation", DocumentFormat="JSON",
                        Content=json.dumps(_RUNBOOK), TargetType="/AWS::CloudFormation::WaitCondition", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_guarded(lambda: ssm.delete_document(Name=runbook), "InvalidDocument"))
    action_id = sc.create_service_action(
        Name=ctx.unique_name("sim2real-sc-note-"), DefinitionType="SSM_AUTOMATION",
        Definition={"Name": runbook, "Version": "1",
                    "Parameters": json.dumps([{"Name": "Note", "Type": "TARGET"}])},
        IdempotencyToken=uuid.uuid4().hex)["ServiceActionDetail"]["ServiceActionSummary"]["Id"]
    assert re.fullmatch(r"act-[a-z0-9]{13}", action_id), (
        f"the new service action id is {len(action_id)} characters and not of the form act-<13>")
    ctx.on_cleanup(_guarded(lambda: sc.delete_service_action(Id=action_id), "ResourceNotFoundException"))
    sc.associate_service_action_with_provisioning_artifact(
        ProductId=product_id, ProvisioningArtifactId=artifact_id, ServiceActionId=action_id)
    ctx.on_cleanup(_guarded(lambda: sc.disassociate_service_action_from_provisioning_artifact(
        ProductId=product_id, ProvisioningArtifactId=artifact_id, ServiceActionId=action_id),
        "ResourceNotFoundException"))

    launched = sc.provision_product(
        ProductId=product_id, ProvisioningArtifactId=artifact_id, PathId=path_id,
        ProvisionedProductName=ctx.unique_name("sim2real-sc-held-pp-"),
        ProvisionToken=uuid.uuid4().hex, Tags=[{"Key": "sim2real", "Value": CHECK}])["RecordDetail"]
    pp_id = launched["ProvisionedProductId"]
    assert re.fullmatch(r"pp-[a-z0-9]{13}", pp_id), (
        f"the launched provisioned product id is {len(pp_id)} characters and not of the form pp-<13>")
    stack_name = f"SC-{ctx.account}-{pp_id}"

    def open_gate():
        try:
            cfn.signal_resource(StackName=stack_name, LogicalResourceId="Gate",
                                UniqueId="release", Status="SUCCESS")
        except ClientError as exc:
            # ValidationError: the stack is not (or no longer) waiting on Gate.
            if exc.response["Error"]["Code"] != "ValidationError":
                raise

    def status():
        return sc.describe_provisioned_product(Id=pp_id)["ProvisionedProductDetail"]["Status"]

    def retire():
        open_gate()
        _wait_for(status, lambda s: s not in _SETTLED_OUT, "a settled provisioned product", budget_s=300)
        sc.terminate_provisioned_product(ProvisionedProductId=pp_id, TerminateToken=uuid.uuid4().hex)
        stop = time.monotonic() + 300
        while time.monotonic() < stop:
            try:
                status()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(2)
        raise AssertionError(f"provisioned product {pp_id!r} still present 300s after terminate")
    ctx.on_cleanup(retire)

    def gate_state():
        try:
            return cfn.describe_stack_resource(StackName=stack_name, LogicalResourceId="Gate")[
                "StackResourceDetail"]["ResourceStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationError":
                raise
            return None
    _wait_for(gate_state, lambda s: s == "CREATE_IN_PROGRESS", "the stack waiting at Gate", budget_s=240)
    held = status()
    assert held == "UNDER_CHANGE", f"with its stack still creating the product is {held!r}"

    refused = _refusal(lambda: sc.execute_provisioned_product_service_action(
        ProvisionedProductId=pp_id, ServiceActionId=action_id, ExecuteToken=uuid.uuid4().hex))
    code, message = refused
    assert code == "ValidationException", (
        f"executing the action on an UNDER_CHANGE product answered code {code!r}")
    message = message or ""
    assert message.startswith("Can't execute action ") and message.endswith(
        " because it's still under change or its status does not allow Actions."), (
        f"the refusal message does not say the product is under change: {message!r}")
    still = status()
    assert still == "UNDER_CHANGE", f"after the refused action the product is {still!r}"
    kinds = {kind for _, kind in _record_types(sc, pp_id)}
    assert kinds == {"PROVISION_PRODUCT"}, (
        f"after the refused action the product's record history holds {sorted(kinds)!r}, "
        f"expected only its PROVISION_PRODUCT record")

    open_gate()
    settled = _wait_for(status, lambda s: s not in _SETTLED_OUT, "a settled provisioned product", budget_s=300)
    assert settled == "AVAILABLE", f"after the gate opened the product settled at {settled!r}"

    gate_id = cfn.describe_stack_resource(StackName=stack_name, LogicalResourceId="Gate")[
        "StackResourceDetail"]["PhysicalResourceId"]
    ran = sc.execute_provisioned_product_service_action(
        ProvisionedProductId=pp_id, ServiceActionId=action_id,
        ExecuteToken=uuid.uuid4().hex)["RecordDetail"]
    assert ran["RecordType"] == "EXECUTE_PROVISIONED_PRODUCT_ACTION", (
        f"the accepted action opened a record of type {ran['RecordType']!r}")
    assert re.fullmatch(r"rec-[a-z0-9]{13}", ran["RecordId"]), (
        f"the action record id is {len(ran['RecordId'])} characters and not of the form rec-<13>")
    record = _wait_for(lambda: sc.describe_record(Id=ran["RecordId"]),
                       lambda r: r["RecordDetail"]["Status"] in ("SUCCEEDED", "FAILED"),
                       "a finished action record", budget_s=180)
    outputs = {o["OutputKey"]: o["OutputValue"] for o in record.get("RecordOutputs", [])}
    assert record["RecordDetail"]["Status"] == "SUCCEEDED", (
        f"the action record ended {record['RecordDetail']['Status']!r} with outputs {outputs!r}")
    assert outputs.get("ProvisionedProductActionId") == action_id, (
        f"the action record names action {outputs.get('ProvisionedProductActionId')!r}")

    runs = ssm.describe_automation_executions(
        Filters=[{"Key": "DocumentNamePrefix", "Values": [runbook]}])["AutomationExecutionMetadataList"]
    states = sorted((r["DocumentName"], r["AutomationExecutionStatus"]) for r in runs)
    assert states == [(runbook, "Success")], (
        f"Automation ran the action's runbook as {states!r}, expected exactly one Success")
    notes = ssm.get_automation_execution(AutomationExecutionId=runs[0]["AutomationExecutionId"])[
        "AutomationExecution"]["Parameters"].get("Note")
    assert notes == [gate_id], (
        f"TARGET resolved Note to {notes!r}, expected the physical id of the stack's Gate resource")

    history = _record_types(sc, pp_id)
    action_records = [rid for rid, kind in history if kind == "EXECUTE_PROVISIONED_PRODUCT_ACTION"]
    assert action_records == [ran["RecordId"]], (
        f"the record history holds {len(action_records)} action record(s), expected only the "
        f"accepted one")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
