"""execute-service-action-unknown-provisioned-product-rejected."""
from __future__ import annotations

import json
import re
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-service-action-unknown-provisioned-product-rejected"
GROUP = "self-service-actions"
SERVICES = ["servicecatalog"]

# One SSM parameter is the stack's only resource; its name is what a TARGET parameter resolves to.
_PRODUCT_TEMPLATE = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Knob": {"Type": "AWS::SSM::Parameter",
                           "Properties": {"Type": "String", "Value": "initial"}}},
}

# A runbook that only waits a second, so running it changes nothing outside the execution itself.
_RUNBOOK = {
    "schemaVersion": "0.3",
    "description": "Wait one second against the provisioned parameter.",
    "parameters": {"Names": {"type": "StringList", "description": "Provisioned parameter names."}},
    "mainSteps": [{"name": "Hold", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}],
}

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_SETTLING = ("CREATED", "IN_PROGRESS", "IN_PROGRESS_IN_ERROR")

# A new session can be refused as unknown, then as denied, until IAM propagation finishes.
_WARMING = ("UnrecognizedClientException", "AccessDeniedException")


def _ignore_missing(undo, *codes):
    """A teardown that treats only the resource's own not-found codes as already gone."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run_undo


def _refused(fn):
    """(code, message) of the ClientError fn raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted but should have been refused: {answer!r}")


def _poll(read, settled, budget_s, what):
    """read() until settled(value); raises naming `what` and the last value on timeout."""
    deadline = time.time() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        assert time.time() < deadline, f"{what} had not settled after {budget_s}s: {value!r}"
        time.sleep(2)


def _id(value, prefix):
    """value, once it has the catalog id shape: a type prefix, a dash, 13 base-32 characters."""
    ok = isinstance(value, str) and re.fullmatch(prefix + r"-[a-z2-7]{13}", value)
    assert ok, (f"expected an id matching {prefix}-[a-z2-7]{{13}}, got a {type(value).__name__} "
                f"of length {len(value) if isinstance(value, str) else 0}")
    return value


def _end_user(ctx):
    """An IAM role the check owns, granted catalog, stack and runbook access; returns
    (Service Catalog client signed as that role, role ARN)."""
    iam, sts = ctx.client("iam"), ctx.client("sts")
    name = ctx.unique_name("sim2real-sc-ghost-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": "*",
         "Action": ["servicecatalog:*", "cloudformation:*", "s3:GetObject", "ssm:*"]},
        {"Effect": "Allow", "Action": "iam:GetRole", "Resource": arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="catalog-user", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_ignore_missing(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="catalog-user"), "NoSuchEntity"))
    for attempt in range(10):  # a new role becomes assumable only after IAM propagation
        try:
            creds = sts.assume_role(RoleArn=arn, RoleSessionName="catalog-user")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    sc = ctx.client("servicecatalog", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})
    for attempt in range(10):  # the inline policy reaches the session after propagation too
        try:
            sc.list_portfolios()
            return sc, arn
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _WARMING or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))


def _template_url(ctx):
    """Upload the product template to a bucket the check owns and return its object URL."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-sc-ghost-src-")
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)

    def drop():
        for item in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    ctx.on_cleanup(_ignore_missing(drop, "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="stack.json", Body=json.dumps(_PRODUCT_TEMPLATE).encode())
    return ctx.s3_object_url(
        f"https://{bucket}.s3.{ctx.region}.amazonaws.com/stack.json", bucket, "stack.json")


def _new_action(ctx, sc, document):
    """A self-service action running `document` with its Names parameter bound to TARGET."""
    detail = sc.create_service_action(
        Name=ctx.unique_name("sim2real-sc-ghost-act-"), DefinitionType="SSM_AUTOMATION",
        Definition={"Name": document, "Version": "1",
                    "Parameters": json.dumps([{"Name": "Names", "Type": "TARGET"}])},
        Description="sim2real self-service action", IdempotencyToken=uuid.uuid4().hex)
    action_id = detail["ServiceActionDetail"]["ServiceActionSummary"]["Id"]
    ctx.on_cleanup(_ignore_missing(lambda: sc.delete_service_action(Id=action_id),
                                   "ResourceNotFoundException"))
    return _id(action_id, "act")


def _action_records(sc, pp_id):
    """Every EXECUTE_PROVISIONED_PRODUCT_ACTION record id in the provisioned product's history."""
    found, token = [], None
    while True:
        kw = {"AccessLevelFilter": {"Key": "Account", "Value": "self"},
              "SearchFilter": {"Key": "provisionedproduct", "Value": pp_id}}
        if token:
            kw["PageToken"] = token
        page = sc.list_record_history(**kw)
        found += [r["RecordId"] for r in page.get("RecordDetails", [])
                  if r["RecordType"] == "EXECUTE_PROVISIONED_PRODUCT_ACTION"]
        token = page.get("NextPageToken")
        if not token:
            return found


@tags("axis:rejection", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data", "cap:c3")
def run(ctx) -> None:
    """ExecuteProvisionedProductServiceAction naming a provisioned product that does not exist is
    refused with ValidationException naming the id and runs nothing; the same associated action
    against the real provisioned product runs its runbook to a successful execution."""
    sc, actor = _end_user(ctx)
    ssm = ctx.client("ssm")
    url = _template_url(ctx)

    created = sc.create_product(
        Name=ctx.unique_name("sim2real-sc-ghost-prod-"), Owner="sim2real", Tags=_TAG,
        ProductType="CLOUD_FORMATION_TEMPLATE", IdempotencyToken=uuid.uuid4().hex,
        ProvisioningArtifactParameters={"Name": "v1", "Type": "CLOUD_FORMATION_TEMPLATE",
                                        "Info": {"LoadTemplateFromURL": url}})
    product = created["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
    artifact = created["ProvisioningArtifactDetail"]["Id"]
    ctx.on_cleanup(_ignore_missing(lambda: sc.delete_product(Id=product),
                                   "ResourceNotFoundException"))
    _id(product, "prod")
    _id(artifact, "pa")
    portfolio = sc.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-sc-ghost-pf-"), ProviderName="sim2real", Tags=_TAG,
        IdempotencyToken=uuid.uuid4().hex)["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_ignore_missing(lambda: sc.delete_portfolio(Id=portfolio),
                                   "ResourceNotFoundException"))
    _id(portfolio, "port")
    sc.associate_product_with_portfolio(ProductId=product, PortfolioId=portfolio)
    ctx.on_cleanup(_ignore_missing(lambda: sc.disassociate_product_from_portfolio(
        ProductId=product, PortfolioId=portfolio), "ResourceNotFoundException"))
    sc.associate_principal_with_portfolio(PortfolioId=portfolio, PrincipalARN=actor,
                                          PrincipalType="IAM")
    ctx.on_cleanup(_ignore_missing(lambda: sc.disassociate_principal_from_portfolio(
        PortfolioId=portfolio, PrincipalARN=actor), "ResourceNotFoundException"))

    document = ctx.unique_name("sim2real-sc-ghost-doc-")
    ssm.create_document(Name=document, DocumentType="Automation", DocumentFormat="JSON",
                        TargetType="/AWS::SSM::Parameter", Content=json.dumps(_RUNBOOK), Tags=_TAG)
    ctx.on_cleanup(_ignore_missing(lambda: ssm.delete_document(Name=document), "InvalidDocument"))
    action = _new_action(ctx, sc, document)
    sc.associate_service_action_with_provisioning_artifact(
        ProductId=product, ProvisioningArtifactId=artifact, ServiceActionId=action)
    ctx.on_cleanup(_ignore_missing(
        lambda: sc.disassociate_service_action_from_provisioning_artifact(
            ProductId=product, ProvisioningArtifactId=artifact, ServiceActionId=action),
        "ResourceNotFoundException"))

    def paths():
        try:
            return sc.list_launch_paths(ProductId=product).get("LaunchPathSummaries", [])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return []
    path = _id(_poll(paths, bool, 120, "the product's launch paths")[0]["Id"], "lpv[0-9]")

    launched = sc.provision_product(
        ProductId=product, ProvisioningArtifactId=artifact, PathId=path, Tags=_TAG,
        ProvisionedProductName=ctx.unique_name("sim2real-sc-ghost-prod-pp-"),
        ProvisionToken=uuid.uuid4().hex)["RecordDetail"]
    pp = launched["ProvisionedProductId"]

    def terminate():
        _poll(lambda: sc.describe_provisioned_product(Id=pp)["ProvisionedProductDetail"]["Status"],
              lambda s: s != "UNDER_CHANGE", 50, "the provisioned product before terminating")
        try:
            sc.terminate_provisioned_product(ProvisionedProductId=pp, IgnoreErrors=True,
                                             TerminateToken=uuid.uuid4().hex)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        deadline = time.time() + 50
        while True:
            try:
                sc.describe_provisioned_product(Id=pp)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            assert time.time() < deadline, f"provisioned product {pp!r} still present after 50s"
            time.sleep(2)
    ctx.on_cleanup(terminate)
    _id(pp, "pp")
    _id(launched["RecordId"], "rec")

    detail = _poll(lambda: sc.describe_provisioned_product(Id=pp)["ProvisionedProductDetail"],
                   lambda d: d["Status"] != "UNDER_CHANGE", 300, "the launch")
    assert detail["Status"] == "AVAILABLE", (
        f"the launch settled at {detail['Status']!r} ({detail.get('StatusMessage')!r}), "
        f"expected 'AVAILABLE'")

    # An id with the real provisioned product's exact shape that names nothing in this account,
    # so the refusal is for absence and not for format.
    ghost = _id("pp-" + "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz234567")
                                for _ in range(13)), "pp")
    assert ghost != pp, "the made-up provisioned product id collided with the real one"
    code, message = _refused(lambda: sc.execute_provisioned_product_service_action(
        ProvisionedProductId=ghost, ServiceActionId=action, ExecuteToken=uuid.uuid4().hex))
    expected = ("ValidationException", f"Provisioned product not found: {ghost}")
    assert (code, message) == expected, f"expected {expected!r}, got {(code, message)!r}"

    after = sc.describe_provisioned_product(Id=pp)["ProvisionedProductDetail"]
    assert (after["Status"], after["LastRecordId"]) == ("AVAILABLE", detail["LastRecordId"]), (
        f"the refused call moved the real provisioned product to {after['Status']!r} with last "
        f"record changed={after['LastRecordId'] != detail['LastRecordId']}")
    stray = _action_records(sc, pp)
    assert stray == [], f"the refused call left {len(stray)} action record(s) in the history"

    # Positive control: the identical call naming the real provisioned product runs.
    started = sc.execute_provisioned_product_service_action(
        ProvisionedProductId=pp, ServiceActionId=action,
        ExecuteToken=uuid.uuid4().hex)["RecordDetail"]
    _id(started["RecordId"], "rec")
    assert started["RecordType"] == "EXECUTE_PROVISIONED_PRODUCT_ACTION", (
        f"the action produced a {started['RecordType']!r} record")
    record = _poll(lambda: sc.describe_record(Id=started["RecordId"]),
                   lambda r: r["RecordDetail"]["Status"] not in _SETTLING, 240, "the action record")
    assert record["RecordDetail"]["Status"] == "SUCCEEDED", (
        f"the action's record ended {record['RecordDetail']['Status']!r} with errors "
        f"{record['RecordDetail'].get('RecordErrors')!r}")
    outputs = {o["OutputKey"]: o["OutputValue"] for o in record.get("RecordOutputs", [])}
    assert outputs.get("ProvisionedProductActionId") == action, (
        f"the record names action id equal={outputs.get('ProvisionedProductActionId') == action}")
    assert "AutomationExecutionID" in outputs, (
        f"the record's outputs {sorted(outputs)!r} carry no AutomationExecutionID")

    # The runbook really ran: read the execution from Systems Manager itself.
    execution = ssm.get_automation_execution(
        AutomationExecutionId=outputs["AutomationExecutionID"])["AutomationExecution"]
    assert (execution["DocumentName"], execution["AutomationExecutionStatus"]) == (
        document, "Success"), (
        f"the automation execution ran document equal={execution['DocumentName'] == document} "
        f"and ended {execution['AutomationExecutionStatus']!r}, expected 'Success'")
    history = _poll(lambda: _action_records(sc, pp), bool, 60, "the action record history")
    assert history == [started["RecordId"]], (
        f"the history holds {len(history)} action record(s), expected only the accepted one")
    _poll(lambda: sc.describe_provisioned_product(Id=pp)["ProvisionedProductDetail"]["Status"],
          lambda s: s == "AVAILABLE", 120, "the provisioned product after the action")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
