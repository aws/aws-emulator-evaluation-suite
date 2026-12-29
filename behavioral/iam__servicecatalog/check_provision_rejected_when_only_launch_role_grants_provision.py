"""provision-rejected-when-only-launch-role-grants-provision."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "provision-rejected-when-only-launch-role-grants-provision"
GROUP = "access"
SERVICES = ["iam", "servicecatalog"]

_SESSION = "sim2real-end-user"
_STACK_TEMPLATE = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Handle": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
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


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {got!r}")


def _until(fn, retry_code: str, attempts: int = 10):
    """``fn()`` retried with backoff while it answers ``retry_code`` (IAM propagation)."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _shaped(value, pattern: str, what: str) -> None:
    """Fails unless ``value`` has the form AWS documents for ``what``."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} is not of the form {pattern}: got {type(value).__name__} of length "
        f"{len(value) if isinstance(value, str) else 0}"
    )


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _new_role(ctx, iam, prefix: str, principal: dict, statements: list) -> tuple:
    name = ctx.unique_name(prefix)[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="base",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="base"),
                             "NoSuchEntity"))
    return name, arn


def _settle(sc, pp_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        detail = sc.describe_provisioned_product(Id=pp_id)["ProvisionedProductDetail"]
        if detail["Status"] != "UNDER_CHANGE":
            return detail
        assert time.monotonic() < deadline, f"still UNDER_CHANGE after {budget_s}s"
        time.sleep(2)


def _terminate_and_wait(sc, pp_id: str, budget_s: float) -> None:
    sc.terminate_provisioned_product(ProvisionedProductId=pp_id, TerminateToken=uuid.uuid4().hex)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sc.describe_provisioned_product(Id=pp_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        assert time.monotonic() < deadline, f"provisioned product not gone after {budget_s}s"
        time.sleep(2)


def _named(sc, name: str) -> list:
    hits, token = [], None
    while True:
        page = sc.search_provisioned_products(
            AccessLevelFilter={"Key": "Account", "Value": "self"},
            Filters={"SearchQuery": [f"name:{name}"]}, **({"PageToken": token} if token else {}))
        hits += [p for p in page["ProvisionedProducts"] if p["Name"] == name]
        token = page.get("NextPageToken")
        if not token:
            return hits


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """servicecatalog:ProvisionProduct in the launch role does not let an end user provision:
    the caller's own policy must allow it, and the identical call succeeds once it does.

    Reference: https://docs.aws.amazon.com/servicecatalog/latest/adminguide/constraints-launch.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    s3 = ctx.client("s3")
    admin = ctx.client("servicecatalog")

    bucket = ctx.unique_name("sim2real-xsvc-sctpl-").lower()
    loc = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **loc)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="stack.json", Body=json.dumps(_STACK_TEMPLATE).encode())
    template_url = ctx.s3_object_url(
        f"https://{bucket}.s3.{ctx.region}.amazonaws.com/stack.json", bucket, "stack.json")

    # The launch role holds every provisioning permission, ProvisionProduct included.
    launch_name, launch_arn = _new_role(
        ctx, iam, "sim2real-xsvc-sclaunch-", {"Service": "servicecatalog.amazonaws.com"}, [
            {"Effect": "Allow", "Action": ["cloudformation:*"], "Resource": "*"},
            # Service Catalog hands CloudFormation its own stored copy of the template.
            {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "*"},
            {"Effect": "Allow", "Action": [
                "servicecatalog:ProvisionProduct", "servicecatalog:TerminateProvisionedProduct",
                "servicecatalog:UpdateProvisionedProduct"], "Resource": "*"},
        ])
    _shaped(launch_arn, rf"arn:[a-z-]+:iam::{ctx.account}:role/{re.escape(launch_name)}",
            "the launch role's Arn")
    partition = launch_arn.split(":")[1]
    # The end user may browse, read and terminate, but its own policy grants no ProvisionProduct.
    user_name, user_arn = _new_role(
        ctx, iam, "sim2real-xsvc-scuser-", {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}, [
            {"Effect": "Allow", "Action": [
                "servicecatalog:ListLaunchPaths", "servicecatalog:DescribeProduct",
                "servicecatalog:DescribeProvisioningParameters",
                "servicecatalog:DescribeProvisionedProduct", "servicecatalog:DescribeRecord",
                "servicecatalog:SearchProvisionedProducts",
                "servicecatalog:TerminateProvisionedProduct"], "Resource": "*"},
        ])

    created = admin.create_product(
        Name=ctx.unique_name("sim2real-xsvc-scprod-"), Owner="sim2real",
        ProductType="CLOUD_FORMATION_TEMPLATE", IdempotencyToken=uuid.uuid4().hex,
        ProvisioningArtifactParameters={"Name": "v1", "Type": "CLOUD_FORMATION_TEMPLATE",
                                        "Info": {"LoadTemplateFromURL": template_url}},
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    product_id = created["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
    artifact_id = created["ProvisioningArtifactDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda: admin.delete_product(Id=product_id),
                             "ResourceNotFoundException"))
    _shaped(product_id, r"prod-[a-z0-9]{13}", "ProductId")
    _shaped(artifact_id, r"pa-[a-z0-9]{13}", "ProvisioningArtifactDetail.Id")
    portfolio_id = admin.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-xsvc-scpf-"), ProviderName="sim2real",
        IdempotencyToken=uuid.uuid4().hex, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda: admin.delete_portfolio(Id=portfolio_id),
                             "ResourceNotFoundException"))
    _shaped(portfolio_id, r"port-[a-z0-9]{13}", "PortfolioDetail.Id")
    admin.associate_product_with_portfolio(ProductId=product_id, PortfolioId=portfolio_id)
    ctx.on_cleanup(_teardown(lambda: admin.disassociate_product_from_portfolio(
        ProductId=product_id, PortfolioId=portfolio_id), "ResourceNotFoundException"))
    _until(lambda: admin.associate_principal_with_portfolio(
        PortfolioId=portfolio_id, PrincipalARN=user_arn, PrincipalType="IAM"),
        "ResourceNotFoundException")
    ctx.on_cleanup(_teardown(lambda: admin.disassociate_principal_from_portfolio(
        PortfolioId=portfolio_id, PrincipalARN=user_arn), "ResourceNotFoundException"))
    # CreateConstraint assumes the launch role, which a new trust policy allows only after propagation.
    constraint_id = _until(lambda: admin.create_constraint(
        PortfolioId=portfolio_id, ProductId=product_id, Type="LAUNCH",
        Parameters=json.dumps({"RoleArn": launch_arn}), IdempotencyToken=uuid.uuid4().hex),
        "InvalidParametersException")["ConstraintDetail"]["ConstraintId"]
    ctx.on_cleanup(_teardown(lambda: admin.delete_constraint(Id=constraint_id),
                             "ResourceNotFoundException"))
    _shaped(constraint_id, r"cons-[a-z0-9]{13}", "ConstraintDetail.ConstraintId")

    creds = _until(lambda: sts.assume_role(RoleArn=user_arn, RoleSessionName=_SESSION),
                   "AccessDenied")["Credentials"]
    user = ctx.client("servicecatalog", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})
    path_id = _until(lambda: user.list_launch_paths(ProductId=product_id),
                     "AccessDeniedException")["LaunchPathSummaries"][0]["Id"]
    _shaped(path_id, r"lpv\d-[a-z0-9]{13}", "LaunchPathSummaries[0].Id")

    pp_name = ctx.unique_name("sim2real-xsvc-scpp-")
    token = uuid.uuid4().hex

    def provision():
        return user.provision_product(
            ProductId=product_id, ProvisioningArtifactId=artifact_id, PathId=path_id,
            ProvisionedProductName=pp_name, ProvisionToken=token)

    def terminate_named() -> None:
        # The search index can still list a product already terminated: not-found means gone.
        for hit in _named(admin, pp_name):
            _teardown(lambda i=hit["Id"]: _terminate_and_wait(user, i, 240.0),
                      "ResourceNotFoundException")()

    # Registered before the refused call, so a provisioning a target wrongly accepts is undone.
    ctx.on_cleanup(terminate_named)
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{user_name}/{_SESSION}"
    code, message = _refusal(provision)
    assert (code, message) == ("AccessDeniedException", (
        f"User: {session_arn} is not authorized to perform: servicecatalog:ProvisionProduct "
        f"on resource: arn:{partition}:catalog:{ctx.region}:{ctx.account}:product/{product_id} "
        f"because no identity-based policy allows the servicecatalog:ProvisionProduct action")), (
        f"the end user's ProvisionProduct answered {code!r}: {message!r}"
    )
    refused = _named(admin, pp_name)
    assert refused == [], f"the refused request left {len(refused)} provisioned product(s)"

    iam.put_role_policy(RoleName=user_name, PolicyName="provision", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "servicecatalog:ProvisionProduct",
            "Resource": f"arn:{partition}:catalog:{ctx.region}:{ctx.account}:product/{product_id}"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=user_name,
                                                            PolicyName="provision"),
                             "NoSuchEntity"))
    pp_id = _until(provision, "AccessDeniedException")["RecordDetail"]["ProvisionedProductId"]
    ctx.on_cleanup(_teardown(lambda: _terminate_and_wait(user, pp_id, 240.0),
                             "ResourceNotFoundException"))
    _shaped(pp_id, r"pp-[a-z0-9]{13}", "RecordDetail.ProvisionedProductId")
    detail = _settle(user, pp_id, 240.0)
    assert detail["Status"] == "AVAILABLE", (
        f"the permitted provisioning settled at {detail['Status']!r}: {detail.get('StatusMessage')!r}"
    )
    deadline = time.monotonic() + 60.0
    listed = _named(admin, pp_name)
    while not listed and time.monotonic() < deadline:  # the search index follows the create
        time.sleep(2)
        listed = _named(admin, pp_name)
    assert [p["Id"] for p in listed] == [pp_id], (
        f"the account lists {len(listed)} provisioned product(s) named as the request"
    )

    _terminate_and_wait(user, pp_id, 240.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
