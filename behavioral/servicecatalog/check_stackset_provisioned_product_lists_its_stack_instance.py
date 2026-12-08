"""stackset-provisioned-product-lists-its-stack-instance."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stackset-provisioned-product-lists-its-stack-instance"
GROUP = "stack-set-products"
SERVICES = ["servicecatalog"]

# The longest single wait: a stack set launch or termination with one instance.
_STACK_WAIT_S = 600

# Record states that still move; every other state is final.
_SETTLING = ("CREATED", "IN_PROGRESS", "IN_PROGRESS_IN_ERROR")

_LABEL = [{"Key": "sim2real", "Value": CHECK}]

# Each stack instance holds a single String parameter.
_STACK = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Description": "A single String parameter.",
    "Resources": {"Gauge": {"Type": "AWS::SSM::Parameter",
                            "Properties": {"Type": "String", "Value": "level"}}},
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


def _upload_stack(ctx):
    """The product template, in a bucket the check owns; returns its object URL."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-sc-set-")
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
    s3.put_object(Bucket=bucket, Key="gauge.json", Body=json.dumps(_STACK).encode())
    return ctx.s3_object_url(f"https://{bucket}.s3.{ctx.region}.amazonaws.com/gauge.json",
                             bucket, "gauge.json")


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


def _role(ctx, iam, prefix, principal, actions, resource="*"):
    """A role of the check's own trusting ``principal`` with an inline grant of ``actions``."""
    name = ctx.unique_name(prefix)[:64]
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole", "Principal": principal}]})
    for attempt in range(10):  # a role named as a principal is accepted once IAM propagates it
        try:
            arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                                  Tags=_LABEL)["Role"]["Arn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "MalformedPolicyDocument" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": actions, "Resource": resource}]}
    iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"),
                             "NoSuchEntity"))
    return name, arn


def _signed_as(ctx, arn):
    """A Service Catalog client signed as role ``arn``, once the role and its grant work."""
    sts = ctx.client("sts")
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
    for attempt in range(10):  # the inline grant reaches the session on its own clock too
        try:
            sc.list_portfolios()
            return sc
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "UnrecognizedClientException") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the launcher role never became usable")


@tags("axis:happy-path", "concern:deploy", "plane:control", "cap:c3")
def run(ctx) -> None:
    """A product under a STACKSET constraint for this account and Region launches as a
    CFN_STACKSET provisioned product whose stack instances list exactly that account and Region,
    CURRENT, matching the stack set CloudFormation itself reports.

    Reference: https://docs.aws.amazon.com/servicecatalog/latest/APIReference/API_ListStackInstancesForProvisionedProduct.html
    Reference: https://docs.aws.amazon.com/servicecatalog/latest/adminguide/constraints-stackset.html
    """
    iam, cfn, admin_sc = ctx.client("iam"), ctx.client("cloudformation"), ctx.client(
        "servicecatalog")
    administration, administration_arn = _role(
        ctx, iam, "sim2real-sc-set-adm-", {"Service": "cloudformation.amazonaws.com"},
        ["sts:AssumeRole"], f"arn:aws:iam::{ctx.account}:role/sim2real-sc-set-run-*")
    execution, _ = _role(
        ctx, iam, "sim2real-sc-set-run-", {"AWS": administration_arn},
        ["cloudformation:*", "ssm:*", "s3:GetObject"])
    launcher, launcher_arn = _role(
        ctx, iam, "sim2real-sc-set-user-", {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        ["servicecatalog:*", "cloudformation:*", "ssm:*", "s3:GetObject", "iam:GetRole",
         "iam:PassRole"])
    sc = _signed_as(ctx, launcher_arn)
    url = _upload_stack(ctx)

    made = admin_sc.create_product(
        Name=ctx.unique_name("sim2real-sc-gauge-"), Owner="sim2real", Tags=_LABEL,
        ProductType="CLOUD_FORMATION_TEMPLATE", IdempotencyToken=uuid.uuid4().hex,
        ProvisioningArtifactParameters={"Name": "one", "Type": "CLOUD_FORMATION_TEMPLATE",
                                        "Info": {"LoadTemplateFromURL": url}})
    product = made["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
    ctx.on_cleanup(_teardown(lambda: admin_sc.delete_product(Id=product),
                             "ResourceNotFoundException"))
    _shaped(product, "prod")
    artifact = _shaped(made["ProvisioningArtifactDetail"]["Id"], "pa")
    portfolio = admin_sc.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-sc-shelf-"), ProviderName="sim2real", Tags=_LABEL,
        IdempotencyToken=uuid.uuid4().hex)["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda: admin_sc.delete_portfolio(Id=portfolio),
                             "ResourceNotFoundException"))
    _shaped(portfolio, "port")
    admin_sc.associate_product_with_portfolio(ProductId=product, PortfolioId=portfolio)
    ctx.on_cleanup(_teardown(lambda: admin_sc.disassociate_product_from_portfolio(
        ProductId=product, PortfolioId=portfolio), "ResourceNotFoundException"))
    admin_sc.associate_principal_with_portfolio(PortfolioId=portfolio, PrincipalARN=launcher_arn,
                                                PrincipalType="IAM")
    ctx.on_cleanup(_teardown(lambda: admin_sc.disassociate_principal_from_portfolio(
        PortfolioId=portfolio, PrincipalARN=launcher_arn), "ResourceNotFoundException"))

    rules = {"Version": "2.0", "Properties": {
        "AccountList": ["self"], "RegionList": [ctx.region],
        "AdminRole": administration_arn, "ExecutionRole": execution}}
    constraint = admin_sc.create_constraint(
        PortfolioId=portfolio, ProductId=product, Type="STACKSET",
        Parameters=json.dumps(rules), IdempotencyToken=uuid.uuid4().hex)["ConstraintDetail"]
    ctx.on_cleanup(_teardown(lambda: admin_sc.delete_constraint(Id=constraint["ConstraintId"]),
                             "ResourceNotFoundException"))
    _shaped(constraint["ConstraintId"], "cons")
    assert constraint["Type"] == "STACKSET", f"the constraint is {constraint['Type']!r}"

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
        ProvisionedProductName=ctx.unique_name("sim2real-sc-gauge-pp-"),
        ProvisionToken=uuid.uuid4().hex)["RecordDetail"]
    pp = record["ProvisionedProductId"]
    ctx.on_cleanup(_terminator(ctx, sc, pp))
    _shaped(pp, "pp")
    _shaped(record["RecordId"], "rec")
    settled = _until(lambda: sc.describe_record(Id=record["RecordId"]),
                     lambda r: r["RecordDetail"]["Status"] not in _SETTLING,
                     _wait_s(ctx, _STACK_WAIT_S), "the launch record")
    assert settled["RecordDetail"]["Status"] == "SUCCEEDED", (
        f"the launch ended {settled['RecordDetail']['Status']!r} with "
        f"{len(settled['RecordDetail'].get('RecordErrors', []))} error(s), expected 'SUCCEEDED'")
    outputs = {o["OutputKey"]: o["OutputValue"] for o in settled.get("RecordOutputs", [])}

    detail = sc.describe_provisioned_product(Id=pp)["ProvisionedProductDetail"]
    assert (detail["Type"], detail["Status"]) == ("CFN_STACKSET", "AVAILABLE"), (
        f"the provisioned product is {detail['Type']!r} in {detail['Status']!r}")

    listed = sc.list_stack_instances_for_provisioned_product(
        ProvisionedProductId=pp)["StackInstances"]
    want = [{"Account": ctx.account, "Region": ctx.region, "StackInstanceStatus": "CURRENT"}]
    assert listed == want, (
        f"stack instances were "
        f"{[(i.get('Account') == ctx.account, i.get('Region'), i.get('StackInstanceStatus'))
            for i in listed]!r}; expected one CURRENT instance in this account and Region")

    named = re.fullmatch(
        rf"arn:aws:cloudformation:{re.escape(ctx.region)}:{ctx.account}:stackset/"
        r"(?P<name>[A-Za-z][A-Za-z0-9-]{0,127}):[0-9a-f-]{36}",
        outputs.get("CloudformationStackSetARN", ""))
    assert named, (f"the launch record's outputs {sorted(outputs)!r} name no stack set in this "
                   f"account and Region")
    stack_set = named["name"]

    def stack_set_gone():
        try:
            status = cfn.describe_stack_set(StackSetName=stack_set)["StackSet"]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StackSetNotFoundException":
                return True
            raise
        return status == "DELETED"

    def terminate_then_await_stack_set():
        _terminator(ctx, sc, pp)()
        _until(stack_set_gone, bool, _wait_s(ctx, _STACK_WAIT_S), "the product's stack set")
    ctx.on_cleanup(terminate_then_await_stack_set)

    # CloudFormation's own view of the stack set agrees with what Service Catalog listed.
    summaries = cfn.list_stack_instances(StackSetName=stack_set)["Summaries"]
    seen = [(i["Account"], i["Region"], i["Status"]) for i in summaries]
    assert seen == [(ctx.account, ctx.region, "CURRENT")], (
        f"CloudFormation lists {len(seen)} instance(s) "
        f"{[(a == ctx.account, r, st) for a, r, st in seen]!r} for the product's stack set")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
