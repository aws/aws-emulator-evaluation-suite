"""execute-plan-again-rejected-after-plan-executed."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-plan-again-rejected-after-plan-executed"
GROUP = "plans"
SERVICES = ["servicecatalog"]

_STACK_BODY = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Parameters": {"Colour": {"Type": "String", "Default": "teal"}},
    "Resources": {"Anchor": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
    "Outputs": {"ColourSeen": {"Value": {"Ref": "Colour"}}},
}


def _quiet_if_gone(undo, *gone_codes):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return call


def _rejection(fn):
    """The (code, message) ``fn`` is refused with; raises if ``fn`` succeeds."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got a successful reply {reply!r}")


def _until(read, accept, what, *, wait_s):
    """Read until ``accept`` holds; fail quoting the last answer."""
    limit = time.monotonic() + wait_s
    while True:
        now = read()
        if accept(now):
            return now
        assert time.monotonic() < limit, f"{what} not seen within {wait_s}s; last {now!r}"
        time.sleep(2)


def _launcher(ctx):
    """A role the check creates to launch from the catalog, and a client signed as it."""
    iam, sts = ctx.client("iam"), ctx.client("sts")
    name = ctx.unique_name("sim2real-sc-planner-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_quiet_if_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allowed = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["servicecatalog:*", "cloudformation:*", "s3:GetObject"],
         "Resource": "*"},
        {"Effect": "Allow", "Action": "iam:GetRole", "Resource": arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="planner", PolicyDocument=json.dumps(allowed))
    ctx.on_cleanup(_quiet_if_gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="planner"), "NoSuchEntity"))
    # A new role and its policy reach STS and Service Catalog only after IAM propagates.
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=arn, RoleSessionName="planner")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    sc = ctx.client("servicecatalog", creds={
        "aws_access_key_id": got["AccessKeyId"], "aws_secret_access_key": got["SecretAccessKey"],
        "aws_session_token": got["SessionToken"]})
    for attempt in range(10):
        try:
            sc.list_provisioned_product_plans()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    return sc, arn


def _records_of(sc, pp_id):
    """Every (RecordId, RecordType) in one provisioned product's record history."""
    rows, token = [], None
    while True:
        args = {"SearchFilter": {"Key": "provisionedproduct", "Value": pp_id}}
        if token:
            args["PageToken"] = token
        page = sc.list_record_history(**args)
        rows += [(r["RecordId"], r["RecordType"]) for r in page.get("RecordDetails", [])]
        token = page.get("NextPageToken")
        if not token:
            return sorted(rows)


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A provisioned product plan executes once: executing it again after it reached EXECUTE_SUCCESS
    is refused with InvalidParametersException and opens no second provisioning record.
    """
    s3 = ctx.client("s3")
    sc, planner_arn = _launcher(ctx)

    bucket = ctx.unique_name("sim2real-sc-plan-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)

    def empty_and_drop():
        for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    ctx.on_cleanup(_quiet_if_gone(empty_and_drop, "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="anchor.json", Body=json.dumps(_STACK_BODY).encode())
    source = ctx.s3_object_url(
        f"https://s3.{ctx.region}.amazonaws.com/{bucket}/anchor.json", bucket, "anchor.json")

    product = sc.create_product(
        Name=ctx.unique_name("sim2real-sc-plan-prod-"), Owner="sim2real",
        ProductType="CLOUD_FORMATION_TEMPLATE", IdempotencyToken=uuid.uuid4().hex,
        ProvisioningArtifactParameters={"Name": "one", "Type": "CLOUD_FORMATION_TEMPLATE",
                                        "Info": {"LoadTemplateFromURL": source}},
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    product_id = product["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
    artifact_id = product["ProvisioningArtifactDetail"]["Id"]
    ctx.on_cleanup(_quiet_if_gone(lambda: sc.delete_product(Id=product_id), "ResourceNotFoundException"))
    portfolio_id = sc.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-sc-plan-pf-"), ProviderName="sim2real",
        IdempotencyToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}])["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_quiet_if_gone(lambda: sc.delete_portfolio(Id=portfolio_id),
                                  "ResourceNotFoundException"))
    sc.associate_product_with_portfolio(ProductId=product_id, PortfolioId=portfolio_id)
    ctx.on_cleanup(_quiet_if_gone(lambda: sc.disassociate_product_from_portfolio(
        ProductId=product_id, PortfolioId=portfolio_id), "ResourceNotFoundException"))
    sc.associate_principal_with_portfolio(
        PortfolioId=portfolio_id, PrincipalARN=planner_arn, PrincipalType="IAM")
    ctx.on_cleanup(_quiet_if_gone(lambda: sc.disassociate_principal_from_portfolio(
        PortfolioId=portfolio_id, PrincipalARN=planner_arn), "ResourceNotFoundException"))
    path_id = _until(lambda: sc.list_launch_paths(ProductId=product_id)["LaunchPathSummaries"],
                     bool, "a launch path", wait_s=120)[0]["Id"]

    pp_name = ctx.unique_name("sim2real-sc-plan-pp-")
    plan = sc.create_provisioned_product_plan(
        PlanName=ctx.unique_name("sim2real-sc-plan-once-"), PlanType="CLOUDFORMATION",
        PathId=path_id, ProductId=product_id, ProvisioningArtifactId=artifact_id,
        ProvisionedProductName=pp_name, IdempotencyToken=uuid.uuid4().hex,
        ProvisioningParameters=[{"Key": "Colour", "Value": "amber"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    plan_id, pp_id = plan["PlanId"], plan["ProvisionProductId"]
    assert re.fullmatch(r"plan-[a-z0-9]{13}", plan_id), (
        f"the new plan id is {len(plan_id)} characters and not of the form plan-<13>")
    assert re.fullmatch(r"pp-[a-z0-9]{13}", pp_id), (
        f"the planned provisioned product id is {len(pp_id)} characters and not of the form pp-<13>")

    def plan_status():
        return sc.describe_provisioned_product_plan(PlanId=plan_id)[
            "ProvisionedProductPlanDetails"]["Status"]

    def discard_plan():
        # A plan is deletable only once it is no longer in progress.
        _until(plan_status, lambda s: not s.endswith("_IN_PROGRESS"), "a settled plan", wait_s=300)
        sc.delete_provisioned_product_plan(PlanId=plan_id)
    ctx.on_cleanup(_quiet_if_gone(discard_plan, "ResourceNotFoundException"))

    ready = _until(plan_status, lambda s: s != "CREATE_IN_PROGRESS", "the plan to be created", wait_s=240)
    assert ready == "CREATE_SUCCESS", f"the plan settled at {ready!r}, expected 'CREATE_SUCCESS'"

    first = sc.execute_provisioned_product_plan(
        PlanId=plan_id, IdempotencyToken=uuid.uuid4().hex)["RecordDetail"]
    assert re.fullmatch(r"rec-[a-z0-9]{13}", first["RecordId"]), (
        f"the execution record id is {len(first['RecordId'])} characters and not of the form rec-<13>")

    def pp_status():
        return sc.describe_provisioned_product(Id=pp_id)["ProvisionedProductDetail"]["Status"]

    def terminate_and_wait():
        _until(pp_status, lambda s: s not in ("UNDER_CHANGE", "PLAN_IN_PROGRESS"),
               "a settled provisioned product", wait_s=300)
        sc.terminate_provisioned_product(ProvisionedProductId=pp_id, TerminateToken=uuid.uuid4().hex)
        limit = time.monotonic() + 300
        while time.monotonic() < limit:
            try:
                pp_status()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(2)
        raise AssertionError(f"provisioned product {pp_id!r} outlived its terminate by 300s")
    ctx.on_cleanup(_quiet_if_gone(terminate_and_wait, "ResourceNotFoundException"))

    assert (first["RecordType"], first["ProvisionedProductId"]) == ("PROVISION_PRODUCT", pp_id), (
        f"executing the plan opened {first['RecordType']!r} for "
        f"{'the planned product' if first['ProvisionedProductId'] == pp_id else 'another product'}")
    finished = _until(lambda: sc.describe_record(Id=first["RecordId"])["RecordDetail"]["Status"],
                      lambda s: s in ("SUCCEEDED", "FAILED"), "the provisioning record to finish",
                      wait_s=420)
    assert finished == "SUCCEEDED", f"the plan's provisioning record ended {finished!r}"
    live = _until(pp_status, lambda s: s not in ("UNDER_CHANGE", "PLAN_IN_PROGRESS"),
                  "a settled provisioned product", wait_s=300)
    assert live == "AVAILABLE", f"the planned product settled at {live!r}, expected 'AVAILABLE'"
    seen = {o["OutputKey"]: o["OutputValue"] for o in
            sc.get_provisioned_product_outputs(ProvisionedProductId=pp_id)["Outputs"]}
    assert seen.get("ColourSeen") == "amber", (
        f"the planned parameter reached the stack as {seen.get('ColourSeen')!r}, expected 'amber'")

    done = _until(plan_status, lambda s: s in ("EXECUTE_SUCCESS", "EXECUTE_FAILED"),
                  "the plan to record its execution", wait_s=180)
    assert done == "EXECUTE_SUCCESS", f"the executed plan settled at {done!r}"
    before = _records_of(sc, pp_id)
    assert (first["RecordId"], "PROVISION_PRODUCT") in before, (
        f"the product's record history {before!r} lacks the execution's own record")
    again = _rejection(lambda: sc.execute_provisioned_product_plan(
        PlanId=plan_id, IdempotencyToken=uuid.uuid4().hex))
    assert again == ("InvalidParametersException",
                     "Cannot execute ProvisionProduct Plan. Plan is in Invalid State EXECUTE_SUCCESS"), (
        f"executing the already executed plan answered {again!r}")

    history = _records_of(sc, pp_id)
    assert history == before, (
        f"the refused second execution changed the product's record history from {len(before)} "
        f"to {len(history)} record(s) of types {sorted({k for _, k in history})!r}")
    after = plan_status()
    assert after == "EXECUTE_SUCCESS", f"after the refused execution the plan reads {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
