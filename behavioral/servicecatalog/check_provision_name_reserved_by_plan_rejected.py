"""provision-name-reserved-by-plan-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "provision-name-reserved-by-plan-rejected"
GROUP = "plans"
SERVICES = ["servicecatalog"]

_MARKER_TEMPLATE = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Spot": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
    "Outputs": {"Launched": {"Value": "by-name"}},
}

_BUSY = ("UNDER_CHANGE", "PLAN_IN_PROGRESS")


def _unless_missing(undo, *missing):
    """Wrap a delete so that only the resource's own not-found codes pass silently."""
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return go


def _refused_with(fn):
    """(code, message) of the refusal ``fn`` meets; an accepted call fails the check."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, returning {accepted!r}")


def _settle(read, finished, label, *, deadline_s):
    """Re-read until ``finished`` is true of the answer, failing with the last answer."""
    cutoff = time.monotonic() + deadline_s
    while True:
        answer = read()
        if finished(answer):
            return answer
        assert time.monotonic() < cutoff, f"{label}: still {answer!r} after {deadline_s}s"
        time.sleep(2)


def _buyer(ctx):
    """An IAM role this check owns, granted catalog launch rights, and a client signed as it."""
    iam, sts = ctx.client("iam"), ctx.client("sts")
    role = ctx.unique_name("sim2real-sc-buyer-")[:64]
    arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}))["Role"]["Arn"]
    ctx.on_cleanup(_unless_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="buyer", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": "*",
             "Action": ["servicecatalog:*", "cloudformation:*", "s3:GetObject"]},
            {"Effect": "Allow", "Action": "iam:GetRole", "Resource": arn}]}))
    ctx.on_cleanup(_unless_missing(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="buyer"), "NoSuchEntity"))
    # IAM changes reach STS and Service Catalog after propagation, which no API reports.
    for attempt in range(10):
        try:
            k = sts.assume_role(RoleArn=arn, RoleSessionName="buyer")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    sc = ctx.client("servicecatalog", creds={
        "aws_access_key_id": k["AccessKeyId"], "aws_secret_access_key": k["SecretAccessKey"],
        "aws_session_token": k["SessionToken"]})
    for attempt in range(10):
        try:
            sc.search_products()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    return sc, arn


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A provisioned product plan reserves its product name: provisioning that name directly is
    refused with InvalidParametersException, and the same request succeeds once the plan is deleted.
    """
    s3 = ctx.client("s3")
    sc, buyer_arn = _buyer(ctx)

    bucket = ctx.unique_name("sim2real-sc-name-")
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)

    def clear_bucket():
        for entry in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"])
        s3.delete_bucket(Bucket=bucket)
    ctx.on_cleanup(_unless_missing(clear_bucket, "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="marker.json", Body=json.dumps(_MARKER_TEMPLATE).encode())
    where = ctx.s3_object_url(
        f"https://s3.{ctx.region}.amazonaws.com/{bucket}/marker.json", bucket, "marker.json")

    created = sc.create_product(
        Name=ctx.unique_name("sim2real-sc-name-prod-"), Owner="sim2real",
        ProductType="CLOUD_FORMATION_TEMPLATE", IdempotencyToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        ProvisioningArtifactParameters={"Name": "base", "Type": "CLOUD_FORMATION_TEMPLATE",
                                        "Info": {"LoadTemplateFromURL": where}})
    product_id = created["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
    artifact_id = created["ProvisioningArtifactDetail"]["Id"]
    ctx.on_cleanup(_unless_missing(lambda: sc.delete_product(Id=product_id),
                                   "ResourceNotFoundException"))
    portfolio_id = sc.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-sc-name-pf-"), ProviderName="sim2real",
        IdempotencyToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}])["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_unless_missing(lambda: sc.delete_portfolio(Id=portfolio_id),
                                   "ResourceNotFoundException"))
    sc.associate_product_with_portfolio(ProductId=product_id, PortfolioId=portfolio_id)
    ctx.on_cleanup(_unless_missing(lambda: sc.disassociate_product_from_portfolio(
        ProductId=product_id, PortfolioId=portfolio_id), "ResourceNotFoundException"))
    sc.associate_principal_with_portfolio(
        PortfolioId=portfolio_id, PrincipalARN=buyer_arn, PrincipalType="IAM")
    ctx.on_cleanup(_unless_missing(lambda: sc.disassociate_principal_from_portfolio(
        PortfolioId=portfolio_id, PrincipalARN=buyer_arn), "ResourceNotFoundException"))
    path_id = _settle(lambda: sc.list_launch_paths(ProductId=product_id)["LaunchPathSummaries"],
                      bool, "launch path for the buyer", deadline_s=120)[0]["Id"]

    name = ctx.unique_name("sim2real-sc-name-pp-")
    plan = sc.create_provisioned_product_plan(
        PlanName=ctx.unique_name("sim2real-sc-name-plan-"), PlanType="CLOUDFORMATION",
        PathId=path_id, ProductId=product_id, ProvisioningArtifactId=artifact_id,
        ProvisionedProductName=name, IdempotencyToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    plan_id, planned_pp = plan["PlanId"], plan["ProvisionProductId"]
    assert re.fullmatch(r"plan-[a-z0-9]{13}", plan_id), (
        f"the new plan id is {len(plan_id)} characters and not of the form plan-<13>")
    assert re.fullmatch(r"pp-[a-z0-9]{13}", planned_pp), (
        f"the planned provisioned product id is {len(planned_pp)} characters, not pp-<13>")

    def plan_state():
        return sc.describe_provisioned_product_plan(PlanId=plan_id)[
            "ProvisionedProductPlanDetails"]["Status"]

    def drop_plan():
        _settle(plan_state, lambda s: not s.endswith("_IN_PROGRESS"), "plan settling",
                deadline_s=240)
        sc.delete_provisioned_product_plan(PlanId=plan_id)
    ctx.on_cleanup(_unless_missing(drop_plan, "ResourceNotFoundException"))
    state = _settle(plan_state, lambda s: s != "CREATE_IN_PROGRESS", "plan creation", deadline_s=240)
    assert state == "CREATE_SUCCESS", f"the plan settled at {state!r}, expected 'CREATE_SUCCESS'"

    def launch():
        return sc.provision_product(
            ProductId=product_id, ProvisioningArtifactId=artifact_id, PathId=path_id,
            ProvisionedProductName=name, ProvisionToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}])

    refusal = _refused_with(launch)
    code, message = refusal
    assert code == "InvalidParametersException", (
        f"provisioning the name a plan holds answered code {code!r}")
    message = message or ""
    assert message.startswith("A stack named ") and message.endswith(" already exists."), (
        f"the refusal message does not say the plan's name already exists: {message!r}")
    assert name in message, "the refusal message does not name the provisioned product name"
    holder = sc.describe_provisioned_product(Name=name)["ProvisionedProductDetail"]["Id"]
    assert holder == planned_pp, (
        "after the refusal the name resolves to a provisioned product other than the plan's own")

    drop_plan()
    _settle(plan_state_or_gone(sc, plan_id), lambda s: s is None, "plan deletion", deadline_s=180)

    record = launch()["RecordDetail"]
    pp_id = record["ProvisionedProductId"]
    assert re.fullmatch(r"pp-[a-z0-9]{13}", pp_id), (
        f"the launched provisioned product id is {len(pp_id)} characters and not of the form pp-<13>")

    def status():
        return sc.describe_provisioned_product(Id=pp_id)["ProvisionedProductDetail"]["Status"]

    def terminate():
        _settle(status, lambda s: s not in _BUSY, "provisioned product settling", deadline_s=300)
        sc.terminate_provisioned_product(ProvisionedProductId=pp_id, TerminateToken=uuid.uuid4().hex)
        cutoff = time.monotonic() + 300
        while time.monotonic() < cutoff:
            try:
                status()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(2)
        raise AssertionError(f"provisioned product {pp_id!r} still exists 300s after terminate")
    ctx.on_cleanup(_unless_missing(terminate, "ResourceNotFoundException"))

    final = _settle(status, lambda s: s not in _BUSY, "provisioning", deadline_s=360)
    assert final == "AVAILABLE", f"the released name provisioned to {final!r}, expected 'AVAILABLE'"
    named = sc.describe_provisioned_product(Name=name)["ProvisionedProductDetail"]
    assert named["Id"] == pp_id, "the name now resolves to a product other than the new launch"
    outputs = {o["OutputKey"]: o["OutputValue"] for o in
               sc.get_provisioned_product_outputs(ProvisionedProductId=pp_id)["Outputs"]}
    assert outputs.get("Launched") == "by-name", (
        f"the launched stack's outputs are {sorted(outputs)!r}, missing Launched='by-name'")


def plan_state_or_gone(sc, plan_id):
    """A reader of the plan's status that returns None once the plan no longer exists."""
    def read():
        try:
            return sc.describe_provisioned_product_plan(PlanId=plan_id)[
                "ProvisionedProductPlanDetails"]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise
    return read


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
