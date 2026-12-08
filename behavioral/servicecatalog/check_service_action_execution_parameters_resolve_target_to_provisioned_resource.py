"""service-action-execution-parameters-resolve-target-to-provisioned-resource."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-action-execution-parameters-resolve-target-to-provisioned-resource"
GROUP = "self-service-actions"
SERVICES = ["servicecatalog"]

# The longest single wait: a launch or a termination of a one-resource stack.
_STACK_WAIT_S = 420

# Record states that still move; every other state is final.
_SETTLING = ("CREATED", "IN_PROGRESS", "IN_PROGRESS_IN_ERROR")

_LABEL = [{"Key": "sim2real", "Value": CHECK}]

# The product's stack holds a single String parameter, so it has exactly one physical resource.
_STACK = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Description": "A single String parameter.",
    "Resources": {"Dial": {"Type": "AWS::SSM::Parameter",
                           "Properties": {"Type": "String", "Value": "low"}}},
}

# The runbook declares one list parameter and a one-second pause; nothing here ever starts it.
_RUNBOOK = {
    "schemaVersion": "0.3",
    "description": "Pause for one second.",
    "parameters": {"Targets": {"type": "StringList", "description": "Resources to act on."},
                   "Mode": {"type": "String", "default": "dry", "description": "A plain value."}},
    "mainSteps": [{"name": "Rest", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}],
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


def _wait_s(ctx, wanted: float) -> float:
    """``wanted`` seconds, or what the check's budget still leaves (never under 30 s)."""
    left = ctx.time_left()
    return wanted if left is None else max(30.0, min(wanted, left - 90.0))


def _until(read, done, budget_s, what):
    """Read until ``done(value)``; raise naming ``what`` and the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s:.0f}s: {value!r}")
        time.sleep(2)


def _shaped(value, kind):
    """``value`` when it is a catalog id of ``kind``: the prefix, a dash, 13 base-32 characters."""
    assert isinstance(value, str) and re.fullmatch(rf"{kind}-[a-z2-7]{{13}}", value), (
        f"expected a {kind}- id of 13 base-32 characters, got {type(value).__name__} "
        f"{value if not isinstance(value, str) else len(value)!r}")
    return value


def _actor(ctx):
    """A role of the check's own with catalog, stack, parameter and object-read rights; returns a
    Service Catalog client signed as that role and the role's ARN."""
    iam, sts = ctx.client("iam"), ctx.client("sts")
    role = ctx.unique_name("sim2real-sc-user-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    rights = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Resource": "*",
        "Action": ["servicecatalog:*", "cloudformation:*", "ssm:*", "s3:GetObject"]},
        # Associating the role with a portfolio reads the role through IAM as the caller.
        {"Effect": "Allow", "Action": "iam:GetRole", "Resource": arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="launch", PolicyDocument=json.dumps(rights))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="launch"),
                             "NoSuchEntity"))
    for attempt in range(10):  # a fresh role is assumable only once IAM has propagated it
        try:
            creds = sts.assume_role(RoleArn=arn, RoleSessionName="launcher")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    sc = ctx.client("servicecatalog", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})
    for attempt in range(10):  # the session's inline policy propagates on its own clock too
        try:
            sc.list_portfolios()
            return sc, arn
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "UnrecognizedClientException") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the launcher role never became usable")


def _upload_stack(ctx):
    """The product template, in a bucket the check owns; returns its object URL."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-sc-tpl-")
    spec = {"Bucket": bucket}
    # us-east-1 is the one Region whose buckets take no LocationConstraint.
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)

    def empty_and_drop():
        for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    ctx.on_cleanup(_teardown(empty_and_drop, "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="dial.json", Body=json.dumps(_STACK).encode())
    return ctx.s3_object_url(f"https://{bucket}.s3.{ctx.region}.amazonaws.com/dial.json",
                             bucket, "dial.json")


def _terminator(ctx, sc, pp_id):
    """A cleanup that terminates the provisioned product and waits until it no longer reads."""

    def gone():
        try:
            sc.describe_provisioned_product(Id=pp_id)
            return False
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise

    def terminate():
        if gone():
            return
        _until(lambda: sc.describe_provisioned_product(Id=pp_id)["ProvisionedProductDetail"]
               ["Status"], lambda s: s != "UNDER_CHANGE", _wait_s(ctx, _STACK_WAIT_S),
               "the provisioned product before termination")
        try:
            sc.terminate_provisioned_product(ProvisionedProductId=pp_id,
                                             TerminateToken=uuid.uuid4().hex)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _until(gone, bool, _wait_s(ctx, _STACK_WAIT_S), "the terminated provisioned product")

    return terminate


@tags("axis:happy-path", "plane:control", "cap:c3")
def run(ctx) -> None:
    """For a provisioned product, a self-service action's execution parameters name each runbook
    parameter it maps: a TARGET parameter defaults to the physical id of the product's one stack
    resource, and the action's own definition is unchanged by the lookup.

    Reference: https://docs.aws.amazon.com/servicecatalog/latest/APIReference/API_DescribeServiceActionExecutionParameters.html
    """
    sc, launcher = _actor(ctx)
    ssm, cfn = ctx.client("ssm"), ctx.client("cloudformation")
    url = _upload_stack(ctx)

    made = sc.create_product(
        Name=ctx.unique_name("sim2real-sc-dial-"), Owner="sim2real", Tags=_LABEL,
        ProductType="CLOUD_FORMATION_TEMPLATE", IdempotencyToken=uuid.uuid4().hex,
        ProvisioningArtifactParameters={"Name": "one", "Type": "CLOUD_FORMATION_TEMPLATE",
                                        "Info": {"LoadTemplateFromURL": url}})
    product = made["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
    ctx.on_cleanup(_teardown(lambda: sc.delete_product(Id=product), "ResourceNotFoundException"))
    _shaped(product, "prod")
    artifact = _shaped(made["ProvisioningArtifactDetail"]["Id"], "pa")

    portfolio = sc.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-sc-rack-"), ProviderName="sim2real", Tags=_LABEL,
        IdempotencyToken=uuid.uuid4().hex)["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda: sc.delete_portfolio(Id=portfolio),
                             "ResourceNotFoundException"))
    _shaped(portfolio, "port")
    sc.associate_product_with_portfolio(ProductId=product, PortfolioId=portfolio)
    ctx.on_cleanup(_teardown(lambda: sc.disassociate_product_from_portfolio(
        ProductId=product, PortfolioId=portfolio), "ResourceNotFoundException"))
    sc.associate_principal_with_portfolio(PortfolioId=portfolio, PrincipalARN=launcher,
                                          PrincipalType="IAM")
    ctx.on_cleanup(_teardown(lambda: sc.disassociate_principal_from_portfolio(
        PortfolioId=portfolio, PrincipalARN=launcher), "ResourceNotFoundException"))

    runbook = ctx.unique_name("sim2real-sc-rest-")
    ssm.create_document(Name=runbook, DocumentType="Automation", DocumentFormat="JSON",
                        TargetType="/AWS::SSM::Parameter", Content=json.dumps(_RUNBOOK),
                        Tags=_LABEL)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=runbook), "InvalidDocument"))
    mapping = json.dumps([{"Name": "Targets", "Type": "TARGET"}])
    action = sc.create_service_action(
        Name=ctx.unique_name("sim2real-sc-rest-act-"), DefinitionType="SSM_AUTOMATION",
        Definition={"Name": runbook, "Version": "1", "Parameters": mapping},
        IdempotencyToken=uuid.uuid4().hex)["ServiceActionDetail"]["ServiceActionSummary"]["Id"]
    ctx.on_cleanup(_teardown(lambda: sc.delete_service_action(Id=action),
                             "ResourceNotFoundException"))
    _shaped(action, "act")
    sc.associate_service_action_with_provisioning_artifact(
        ProductId=product, ProvisioningArtifactId=artifact, ServiceActionId=action,
        IdempotencyToken=uuid.uuid4().hex)
    ctx.on_cleanup(_teardown(lambda: sc.disassociate_service_action_from_provisioning_artifact(
        ProductId=product, ProvisioningArtifactId=artifact, ServiceActionId=action,
        IdempotencyToken=uuid.uuid4().hex), "ResourceNotFoundException"))

    def launch_paths():
        try:
            return sc.list_launch_paths(ProductId=product).get("LaunchPathSummaries", [])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return []
    paths = _until(launch_paths, bool, _wait_s(ctx, 120), "the product's launch path")
    path = paths[0]["Id"]
    assert re.fullmatch(r"lpv\d-[a-z2-7]{13}", path), f"launch path id has length {len(path)}"

    record = sc.provision_product(
        ProductId=product, ProvisioningArtifactId=artifact, PathId=path, Tags=_LABEL,
        ProvisionedProductName=ctx.unique_name("sim2real-sc-dial-pp-"),
        ProvisionToken=uuid.uuid4().hex)["RecordDetail"]
    pp = record["ProvisionedProductId"]
    ctx.on_cleanup(_terminator(ctx, sc, pp))
    _shaped(pp, "pp")
    _shaped(record["RecordId"], "rec")

    settled = _until(lambda: sc.describe_record(Id=record["RecordId"]),
                     lambda r: r["RecordDetail"]["Status"] not in _SETTLING,
                     _wait_s(ctx, _STACK_WAIT_S), "the launch record")
    assert settled["RecordDetail"]["Status"] == "SUCCEEDED", (
        f"the launch ended {settled['RecordDetail']['Status']!r}, expected 'SUCCEEDED'")
    outputs = {o["OutputKey"]: o["OutputValue"] for o in settled.get("RecordOutputs", [])}
    stack_arn = outputs.get("CloudformationStackARN", "")
    assert stack_arn.startswith(f"arn:aws:cloudformation:{ctx.region}:{ctx.account}:stack/"), (
        f"the launch record's outputs {sorted(outputs)!r} name no stack in this account and Region")

    # The one physical resource, read from CloudFormation rather than from Service Catalog.
    resources = cfn.list_stack_resources(StackName=stack_arn)["StackResourceSummaries"]
    physical = [r["PhysicalResourceId"] for r in resources if r["LogicalResourceId"] == "Dial"]
    assert len(resources) == 1 and len(physical) == 1, (
        f"the stack holds {[r['LogicalResourceId'] for r in resources]!r}, expected only 'Dial'")

    answer = sc.describe_service_action_execution_parameters(
        ProvisionedProductId=pp, ServiceActionId=action)["ServiceActionParameters"]
    assert answer == [{"Name": "Targets", "Type": "TARGET", "DefaultValues": physical}], (
        f"execution parameters were {[(p.get('Name'), p.get('Type')) for p in answer]!r} with "
        f"defaults equal to the stack's parameter "
        f"{[p.get('DefaultValues') == physical for p in answer]!r}; expected only "
        f"('Targets', 'TARGET') defaulting to it")

    # Reading the parameters changes neither the action's definition nor the product's state.
    definition = sc.describe_service_action(Id=action)["ServiceActionDetail"]["Definition"]
    mapped = json.loads(definition["Parameters"])
    assert (definition["Name"], mapped) == (runbook, json.loads(mapping)), (
        f"the action's definition now names document equal={definition['Name'] == runbook} "
        f"with parameters {definition['Parameters']!r}")
    status = sc.describe_provisioned_product(Id=pp)["ProvisionedProductDetail"]["Status"]
    assert status == "AVAILABLE", f"the provisioned product is {status!r}, expected 'AVAILABLE'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
