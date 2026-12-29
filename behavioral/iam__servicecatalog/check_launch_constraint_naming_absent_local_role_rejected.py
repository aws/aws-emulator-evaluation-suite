"""launch-constraint-naming-absent-local-role-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-constraint-naming-absent-local-role-rejected"
GROUP = "launch-constraints"
SERVICES = ["iam", "servicecatalog"]

_PRODUCT_TEMPLATE = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Placeholder": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
}
_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shaped(value, pattern: str, what: str) -> str:
    """``value`` when it matches ``pattern`` in full; otherwise fail naming its length."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} does not match {pattern!r}: a {type(value).__name__} of length "
        f"{len(value) if isinstance(value, str) else 0}")
    return value


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop_bucket(s3, bucket: str) -> None:
    listing = s3.list_objects_v2(Bucket=bucket)
    for item in listing.get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _launch_constraints(sc, portfolio_id: str, product_id: str) -> list:
    found, token = [], None
    while True:
        kw = {"PortfolioId": portfolio_id, "ProductId": product_id}
        if token:
            kw["PageToken"] = token
        page = sc.list_constraints_for_portfolio(**kw)
        found += [c for c in page["ConstraintDetails"] if c["Type"] == "LAUNCH"]
        token = page.get("NextPageToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A LAUNCH constraint naming a LocalRoleName that no IAM role in the account has is refused
    with InvalidParametersException; once IAM holds a role of that name, the same call is accepted.
    """
    sc = ctx.client("servicecatalog")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-lrn-").lower()
    create_kw = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_kw)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="t.json", Body=json.dumps(_PRODUCT_TEMPLATE).encode())
    url = ctx.s3_object_url(
        f"https://{bucket}.s3.{ctx.region}.amazonaws.com/t.json", bucket, "t.json")

    created = sc.create_product(
        Name=ctx.unique_name("sim2real-xsvc-lrn-prod-"), Owner="sim2real",
        ProductType="CLOUD_FORMATION_TEMPLATE", IdempotencyToken=uuid.uuid4().hex,
        ProvisioningArtifactParameters={
            "Name": "v1", "Type": "CLOUD_FORMATION_TEMPLATE", "Info": {"LoadTemplateFromURL": url}},
        Tags=_TAG)
    product_id = created["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
    ctx.on_cleanup(_teardown(lambda: sc.delete_product(Id=product_id), "ResourceNotFoundException"))
    _shaped(product_id, r"prod-[a-z0-9]+", "the product id")

    portfolio_id = sc.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-xsvc-lrn-pf-"), ProviderName="sim2real",
        IdempotencyToken=uuid.uuid4().hex, Tags=_TAG)["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda: sc.delete_portfolio(Id=portfolio_id),
                             "ResourceNotFoundException"))
    _shaped(portfolio_id, r"port-[a-z0-9]+", "the portfolio id")
    sc.associate_product_with_portfolio(ProductId=product_id, PortfolioId=portfolio_id)
    ctx.on_cleanup(_teardown(
        lambda: sc.disassociate_product_from_portfolio(ProductId=product_id,
                                                       PortfolioId=portfolio_id),
        "ResourceNotFoundException"))

    role_name = ctx.unique_name("sim2real-xsvc-lrn-role-")[:64]
    params = json.dumps({"LocalRoleName": role_name})

    def constrain():
        return sc.create_constraint(
            PortfolioId=portfolio_id, ProductId=product_id, Type="LAUNCH",
            Parameters=params, IdempotencyToken=uuid.uuid4().hex)

    try:
        got = _refusal(constrain)
    finally:
        for stray in _launch_constraints(sc, portfolio_id, product_id):
            ctx.on_cleanup(_teardown(lambda cid=stray["ConstraintId"]: sc.delete_constraint(Id=cid),
                                     "ResourceNotFoundException"))
    partition = created["ProductViewDetail"]["ProductARN"].split(":")[1]
    role_arn = f"arn:{partition}:iam::{ctx.account}:role/{role_name}"
    assert got == ("InvalidParametersException",
                   f"Access denied while assuming the role {role_arn}"), (
        f"a LocalRoleName no role carries answered {got!r}")
    left = _launch_constraints(sc, portfolio_id, product_id)
    assert left == [], f"the refused constraint is listed anyway: {left!r}"

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "servicecatalog.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    # The new role's trust reaches Service Catalog's assume-role check a few seconds later.
    detail, attempt = None, 0
    while detail is None:
        attempt += 1
        try:
            detail = constrain()["ConstraintDetail"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParametersException" or attempt >= 10:
                raise
            time.sleep(min(2 ** attempt, 15))
    cid = detail["ConstraintId"]
    ctx.on_cleanup(_teardown(lambda: sc.delete_constraint(Id=cid), "ResourceNotFoundException"))
    _shaped(cid, r"cons-[a-z0-9]+", "the accepted constraint id")

    described = sc.describe_constraint(Id=cid)
    assert json.loads(described["ConstraintParameters"]) == {"LocalRoleName": role_name}, (
        f"the accepted constraint holds {described['ConstraintParameters']!r}")
    listed = [c["ConstraintId"] for c in _launch_constraints(sc, portfolio_id, product_id)]
    assert listed == [cid], f"the portfolio lists launch constraints {listed!r}, expected [{cid!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
