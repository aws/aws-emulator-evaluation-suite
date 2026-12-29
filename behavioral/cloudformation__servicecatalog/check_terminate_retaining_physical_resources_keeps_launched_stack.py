"""terminate-retaining-physical-resources-keeps-launched-stack."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "terminate-retaining-physical-resources-keeps-launched-stack"
GROUP = "provisioned-products"
SERVICES = ["cloudformation", "servicecatalog"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_OPEN_RECORD = ("CREATED", "IN_PROGRESS", "IN_PROGRESS_IN_ERROR")
_LAUNCH_WAIT_S = 420.0

# A resource-light product: one handle and an output echoing its parameter.
_PRODUCT = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Parameters": {"Badge": {"Type": "String", "Default": "plain"}},
    "Resources": {"Anchor": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
    "Outputs": {"BadgeOut": {"Value": {"Ref": "Badge"}}},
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


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _shaped(value, prefix: str, what: str) -> str:
    """``value`` once it has Service Catalog's id form: ``prefix`` and 13 lowercase alphanumerics."""
    assert isinstance(value, str) and re.fullmatch(prefix + r"-[a-z0-9]{13}", value), (
        f"the {what} id is not a {prefix}- id: length {len(value) if isinstance(value, str) else 0}")
    return value


def _stack_shaped(ctx, value) -> str:
    """``value`` once it is a CloudFormation stack ARN in the check's own Region and account."""
    pattern = (rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:stack/"
               r"[A-Za-z][A-Za-z0-9-]*/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"the launch record's stack output is not a stack ARN of this account and Region: "
        f"length {len(value) if isinstance(value, str) else 0}")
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
    role = ctx.unique_name("sim2real-xsvc-scret-")[:64]
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]})
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust, Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": "*",
         "Action": ["servicecatalog:*", "cloudformation:*", "s3:GetObject"]},
        {"Effect": "Allow", "Action": "iam:GetRole", "Resource": arn}]})
    iam.put_role_policy(RoleName=role, PolicyName="launch", PolicyDocument=grant)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="launch"),
                             "NoSuchEntity"))
    for attempt in range(10):  # a new role becomes assumable once IAM has propagated it
        try:
            creds = sts.assume_role(RoleArn=arn, RoleSessionName="retainer")["Credentials"]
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
    bucket = ctx.unique_name("sim2real-xsvc-scret-").lower()
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)

    def drop_bucket():
        for item in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    ctx.on_cleanup(_teardown(drop_bucket, "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="anchor.json", Body=json.dumps(_PRODUCT).encode())
    return ctx.s3_object_url(f"https://{bucket}.s3.{ctx.region}.amazonaws.com/anchor.json",
                             bucket, "anchor.json")


def _gone(sc, pp_id: str) -> bool:
    """True once DescribeProvisionedProduct answers not-found for ``pp_id``."""
    try:
        sc.describe_provisioned_product(Id=pp_id)
        return False
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise


def _drop_stack(ctx, cfn, held: dict):
    """A cleanup deleting the launched stack the provisioned product left behind, if any."""

    def drop() -> None:
        stack = held.get("stack")
        if not stack:
            return
        if cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
            return
        cfn.delete_stack(StackName=stack)
        status = _until(lambda: cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"],
                        lambda s: s in ("DELETE_COMPLETE", "DELETE_FAILED"),
                        _budget(ctx, 300.0), "the retained stack's delete")
        if status != "DELETE_COMPLETE":
            raise AssertionError(f"the retained stack's delete ended {status!r}")

    return drop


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


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TerminateProvisionedProduct with RetainPhysicalResources removes the provisioned product, so
    reads and a second terminate answer ResourceNotFoundException, while its CloudFormation stack
    stays, updated only to drop Service Catalog's tags, its resource and outputs in place.

    Reference: https://docs.aws.amazon.com/servicecatalog/latest/APIReference/API_TerminateProvisionedProduct.html
    """
    sc, launcher = _launcher(ctx)
    cfn = ctx.client("cloudformation")
    url = _template_url(ctx)

    made = _until_readable(lambda: sc.create_product(
        Name=ctx.unique_name("sim2real-xsvc-scret-prod-"), Owner="sim2real", Tags=_LABEL,
        ProductType="CLOUD_FORMATION_TEMPLATE", IdempotencyToken=uuid.uuid4().hex,
        ProvisioningArtifactParameters={"Name": "first", "Type": "CLOUD_FORMATION_TEMPLATE",
                                        "Info": {"LoadTemplateFromURL": url}}))
    product = made["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
    ctx.on_cleanup(_teardown(lambda: sc.delete_product(Id=product), "ResourceNotFoundException"))
    _shaped(product, "prod", "product")
    artifact = _shaped(made["ProvisioningArtifactDetail"]["Id"], "pa", "provisioning artifact")
    portfolio = sc.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-xsvc-scret-pf-"), ProviderName="sim2real",
        Tags=_LABEL, IdempotencyToken=uuid.uuid4().hex)["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda: sc.delete_portfolio(Id=portfolio),
                             "ResourceNotFoundException"))
    _shaped(portfolio, "port", "portfolio")
    sc.associate_product_with_portfolio(ProductId=product, PortfolioId=portfolio)
    ctx.on_cleanup(_teardown(lambda: sc.disassociate_product_from_portfolio(
        ProductId=product, PortfolioId=portfolio), "ResourceNotFoundException"))
    sc.associate_principal_with_portfolio(PortfolioId=portfolio, PrincipalARN=launcher,
                                          PrincipalType="IAM")
    ctx.on_cleanup(_teardown(lambda: sc.disassociate_principal_from_portfolio(
        PortfolioId=portfolio, PrincipalARN=launcher), "ResourceNotFoundException"))

    def paths():
        try:
            return sc.list_launch_paths(ProductId=product).get("LaunchPathSummaries", [])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return []
    path = _until(paths, bool, _budget(ctx, 120.0), "the product's launch path")[0]["Id"]
    _shaped(path, r"lpv\d+", "launch path")

    # Registered before the launch so it runs after the terminator: a retained stack is ours.
    held: dict = {}
    ctx.on_cleanup(_drop_stack(ctx, cfn, held))
    badge = ctx.unique_name("badge-")
    launch = sc.provision_product(
        ProductId=product, ProvisioningArtifactId=artifact, PathId=path, Tags=_LABEL,
        ProvisionedProductName=ctx.unique_name("sim2real-xsvc-scret-pp-"),
        ProvisioningParameters=[{"Key": "Badge", "Value": badge}],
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
    outputs = {o["OutputKey"]: o.get("OutputValue") for o in settled.get("RecordOutputs", [])}
    stack = outputs.get("CloudformationStackARN")
    held["stack"] = stack
    _stack_shaped(ctx, stack)
    assert outputs.get("BadgeOut") == badge, (
        f"the launch record's outputs are {sorted(outputs)!r} with BadgeOut equal to the "
        f"parameter: {outputs.get('BadgeOut') == badge!r}")

    # While managed, the stack carries Service Catalog's tags naming the provisioned product.
    managed = cfn.describe_stacks(StackName=stack)["Stacks"][0]
    marks = {t["Key"]: t["Value"] for t in managed.get("Tags", [])}
    assert marks.get("aws:servicecatalog:provisionedProductArn", "").endswith(f"/{pp}") and \
        marks.get("sim2real") == CHECK, f"the managed stack carries tags {sorted(marks)!r}"

    ended = sc.terminate_provisioned_product(
        ProvisionedProductId=pp, TerminateToken=uuid.uuid4().hex,
        RetainPhysicalResources=True)["RecordDetail"]
    assert (ended["RecordType"], ended["ProvisionedProductId"]) == (
        "TERMINATE_PROVISIONED_PRODUCT", pp), (
        f"the terminate record is {ended['RecordType']!r} for the launched product: "
        f"{ended['ProvisionedProductId'] == pp!r}")
    _shaped(ended["RecordId"], "rec", "terminate record")
    closed = _until(lambda: sc.describe_record(Id=ended["RecordId"])["RecordDetail"],
                    lambda r: r["Status"] not in _OPEN_RECORD,
                    _budget(ctx, _LAUNCH_WAIT_S), "the terminate record")
    assert closed["Status"] == "SUCCEEDED", (
        f"the terminate ended {closed['Status']!r}: {closed.get('RecordErrors')!r}")

    # The provisioned product is gone from Service Catalog: a read and a repeat terminate.
    _until(lambda: _gone(sc, pp), bool, _budget(ctx, 120.0), "the terminated provisioned product")
    got = _refusal(lambda: sc.describe_provisioned_product(Id=pp))
    assert got == ("ResourceNotFoundException", f"Provisioned product not found: {pp}"), (
        f"reading the terminated provisioned product answered {got!r}")
    again = _refusal(lambda: sc.terminate_provisioned_product(
        ProvisionedProductId=pp, TerminateToken=uuid.uuid4().hex, RetainPhysicalResources=True))
    assert again == ("ResourceNotFoundException", f"Provisioned product not found: {pp}"), (
        f"terminating it again answered {again!r}")

    # The stack stays in CloudFormation, released: Service Catalog's own tags are stripped by a
    # stack update, the customer's tag, parameter, output and resource are untouched.
    kept = _until(lambda: cfn.describe_stacks(StackName=stack)["Stacks"][0],
                  lambda st: not st["StackStatus"].endswith("_IN_PROGRESS"),
                  _budget(ctx, 300.0), "the retained stack")
    kept_outputs = {o["OutputKey"]: o["OutputValue"] for o in kept.get("Outputs", [])}
    kept_params = {p["ParameterKey"]: p["ParameterValue"] for p in kept.get("Parameters", [])}
    assert (kept["StackStatus"], kept_outputs.get("BadgeOut"), kept_params.get("Badge")) == (
        "UPDATE_COMPLETE", badge, badge), (
        f"the retained stack is {kept['StackStatus']!r} with output and parameter equal to the "
        f"launch value: {(kept_outputs.get('BadgeOut') == badge, kept_params.get('Badge') == badge)!r}")
    kept_tags = sorted(t["Key"] for t in kept.get("Tags", []))
    assert kept_tags == ["sim2real"], f"the retained stack carries tags {kept_tags!r}"
    anchor = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Anchor")
    status = anchor["StackResourceDetail"]["ResourceStatus"]
    assert status == "CREATE_COMPLETE", f"the retained stack's resource is {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
