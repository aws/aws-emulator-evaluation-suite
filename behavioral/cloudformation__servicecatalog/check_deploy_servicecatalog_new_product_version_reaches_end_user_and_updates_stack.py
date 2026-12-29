"""deploy-servicecatalog-new-product-version-reaches-end-user-and-updates-stack."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-servicecatalog-new-product-version-reaches-end-user-and-updates-stack"
GROUP = "deploy"
SERVICES = ["cloudformation", "servicecatalog"]

_GONE = ("ResourceNotFoundException",)



def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, what, budget_s=300.0):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled within {budget_s:.0f}s: {value!r}")
        time.sleep(2)


def _stack_status(cf, stack_id):
    return cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _source_stack(ctx, cf, name, body):
    """A stack whose template becomes the product's version; deleted and awaited at cleanup."""
    stack_id = cf.create_stack(StackName=name, TemplateBody=body,
                               Tags=[{"Key": "sim2real", "Value": name}])["StackId"]

    def _drop():
        cf.delete_stack(StackName=stack_id)
        end = _poll(lambda: _stack_status(cf, stack_id),
                    lambda s: s in ("DELETE_COMPLETE", "DELETE_FAILED"), "source stack delete")
        if end != "DELETE_COMPLETE":
            raise AssertionError(f"source stack delete ended {end!r}")

    ctx.on_cleanup(_drop)
    end = _poll(lambda: _stack_status(cf, stack_id), lambda s: not s.endswith("_IN_PROGRESS"),
                "source stack create")
    assert end == "CREATE_COMPLETE", f"source stack ended {end!r}, expected 'CREATE_COMPLETE'"
    return stack_id


def _launch_policy(partition, region, account):
    """What the role needs to run the product's stack: its own stacks and the stored template."""
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["cloudformation:CreateStack", "cloudformation:DeleteStack",
                    "cloudformation:UpdateStack", "cloudformation:DescribeStackEvents",
                    "cloudformation:SetStackPolicy", "cloudformation:TagResource",
                    "cloudformation:UntagResource"],
         "Resource": f"arn:{partition}:cloudformation:{region}:{account}:stack/SC-*"},
        {"Effect": "Allow",
         "Action": ["cloudformation:DescribeStacks", "cloudformation:GetTemplateSummary",
                    "cloudformation:ValidateTemplate"],
         "Resource": "*"},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
         "Condition": {"StringEquals": {"s3:ExistingObjectTag/servicecatalog:provisioning": "true"}}},
    ]})


def _trust(principal):
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]})


def _template(edition):
    """A resource-free stack whose one output names the product version it came from."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Marker": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
        "Outputs": {"Edition": {"Value": edition}},
    })


_END_USER_ACTIONS = [
    "servicecatalog:DescribeProduct", "servicecatalog:DescribeProvisioningParameters",
    "servicecatalog:ListLaunchPaths", "servicecatalog:ProvisionProduct",
    "servicecatalog:DescribeRecord", "servicecatalog:DescribeProvisionedProduct",
    "servicecatalog:GetProvisionedProductOutputs", "servicecatalog:UpdateProvisionedProduct",
]


def _make_role(ctx, iam, name, trust, policy):
    """A tagged role with one inline policy; the policy goes before the role at cleanup."""
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=policy)
    ctx.on_cleanup(_teardown(lambda r=name: iam.delete_role_policy(RoleName=r, PolicyName="inline"),
                             "NoSuchEntity"))
    return arn


def _user_paths(user_sc, prod_id):
    """The end user's launch paths; empty while the new role's policy is still being refused."""
    try:
        return user_sc.list_launch_paths(ProductId=prod_id)["LaunchPathSummaries"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AccessDeniedException":
            raise
        return []


def _assume(ctx, role_arn):
    """Credentials of ``role_arn``, retried while the new role's trust reaches STS."""
    sts = ctx.client("sts")
    delay = 2.0
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-end-user")["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _settle(sc, record_id, what):
    """The record once it leaves IN_PROGRESS/CREATED, polled within the launch budget."""
    return _poll(lambda: sc.describe_record(Id=record_id)["RecordDetail"],
                 lambda d: d["Status"] in ("SUCCEEDED", "FAILED", "IN_PROGRESS_IN_ERROR"), what, 600.0)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A product version an administrator adds after launch is offered to the end user at once,
    and the end user's UpdateProvisionedProduct to it redeploys the same CloudFormation stack.

    Reference: https://docs.aws.amazon.com/servicecatalog/latest/adminguide/what-is_concepts.html
    """
    cf = ctx.client("cloudformation")
    sc = ctx.client("servicecatalog")
    iam = ctx.client("iam")
    n = {k: ctx.unique_name(f"sim2real-xsvc-scnv-{k}-")
         for k in ("one", "two", "role", "user", "pf", "prod", "pp")}

    first_src = _source_stack(ctx, cf, n["one"], _template("first"))
    second_src = _source_stack(ctx, cf, n["two"], _template("second"))
    partition = first_src.split(":")[1]
    account_root = {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}

    role_arn = _make_role(ctx, iam, n["role"], _trust({"Service": "servicecatalog.amazonaws.com"}),
                          _launch_policy(partition, ctx.region, ctx.account))
    user_arn = _make_role(ctx, iam, n["user"], _trust(account_root), json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _END_USER_ACTIONS, "Resource": "*"}]}))
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(n['user'])}", user_arn), (
        f"CreateRole returned {user_arn!r}")

    pf_id = sc.create_portfolio(DisplayName=n["pf"], ProviderName="sim2real",
                                Tags=[{"Key": "sim2real", "Value": n["pf"]}])["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pf_id: sc.delete_portfolio(Id=p), *_GONE))
    created = sc.create_product(
        Name=n["prod"], Owner="sim2real", ProductType="CLOUD_FORMATION_TEMPLATE",
        Tags=[{"Key": "sim2real", "Value": n["prod"]}],
        ProvisioningArtifactParameters={"Name": "v1", "Type": "CLOUD_FORMATION_TEMPLATE",
                                        "Info": {"ImportFromPhysicalId": first_src}})
    prod_id = created["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
    ctx.on_cleanup(_teardown(lambda p=prod_id: sc.delete_product(Id=p), *_GONE))
    v1 = created["ProvisioningArtifactDetail"]["Id"]
    assert re.fullmatch(r"prod-[a-z0-9]{13}", prod_id) and re.fullmatch(r"pa-[a-z0-9]{13}", v1), (
        f"product id {prod_id!r} or version id {v1!r} lacks its documented prefix")
    ready = _poll(lambda: sc.describe_provisioning_artifact(ProductId=prod_id,
                                                            ProvisioningArtifactId=v1)["Status"],
                  lambda st: st in ("AVAILABLE", "FAILED"), "the first version's status")
    assert ready == "AVAILABLE", f"the first version ended {ready!r}"
    sc.associate_product_with_portfolio(ProductId=prod_id, PortfolioId=pf_id)
    ctx.on_cleanup(_teardown(lambda: sc.disassociate_product_from_portfolio(
        ProductId=prod_id, PortfolioId=pf_id), *_GONE))
    sc.associate_principal_with_portfolio(PortfolioId=pf_id, PrincipalARN=user_arn, PrincipalType="IAM")
    ctx.on_cleanup(_teardown(lambda: sc.disassociate_principal_from_portfolio(
        PortfolioId=pf_id, PrincipalARN=user_arn, PrincipalType="IAM"), *_GONE))

    stored = {}

    def _drop_constraint():
        if "id" in stored:
            sc.delete_constraint(Id=stored["id"])

    ctx.on_cleanup(_teardown(_drop_constraint, *_GONE))
    delay = 2.0
    for attempt in range(10):
        try:
            stored["id"] = sc.create_constraint(
                PortfolioId=pf_id, ProductId=prod_id, Type="LAUNCH",
                Parameters=json.dumps({"RoleArn": role_arn}))["ConstraintDetail"]["ConstraintId"]
            break
        except ClientError as exc:
            # A new role's trust takes a moment to reach the service.
            if exc.response["Error"]["Code"] != "InvalidParametersException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)

    creds = _assume(ctx, user_arn)
    user_sc = ctx.client("servicecatalog", creds=creds)
    paths = _poll(lambda: _user_paths(user_sc, prod_id), bool, "the end user's launch paths", 120.0)
    assert [p["Name"] for p in paths] == [n["pf"]], f"end user launch paths {paths!r}"
    path_id = paths[0]["Id"]

    holder = {}

    def _terminate():
        if "pp" not in holder:
            return
        out = sc.terminate_provisioned_product(ProvisionedProductId=holder["pp"])["RecordDetail"]
        end = _poll(lambda: sc.describe_record(Id=out["RecordId"])["RecordDetail"]["Status"],
                    lambda s: s in ("SUCCEEDED", "FAILED"), "terminate record")
        if end != "SUCCEEDED":
            raise AssertionError(f"terminate record ended {end!r}")

    ctx.on_cleanup(_teardown(_terminate, *_GONE))
    rec = user_sc.provision_product(ProductId=prod_id, ProvisioningArtifactId=v1, PathId=path_id,
                                    ProvisionedProductName=n["pp"],
                                    Tags=[{"Key": "sim2real", "Value": n["pp"]}])["RecordDetail"]
    holder["pp"] = pp_id = rec["ProvisionedProductId"]
    assert re.fullmatch(r"pp-[a-z0-9]{13}", pp_id), f"provisioned product id {pp_id!r}"
    end = _settle(user_sc, rec["RecordId"], "provision record")
    assert end["Status"] == "SUCCEEDED", f"launch ended {end['Status']!r}: {end.get('RecordErrors')!r}"
    outs = {o["OutputKey"]: o["OutputValue"] for o in
            user_sc.get_provisioned_product_outputs(ProvisionedProductId=pp_id)["Outputs"]}
    stack_arn = outs.get("CloudformationStackARN", "")
    assert re.fullmatch(rf"arn:{partition}:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"stack/SC-{ctx.account}-{pp_id}/[0-9a-f-]{{36}}", stack_arn), (
        f"CloudformationStackARN output {stack_arn!r}")
    assert outs.get("Edition") == "first", f"outputs after launch {outs!r}"

    added = sc.create_provisioning_artifact(
        ProductId=prod_id, IdempotencyToken=n["two"][-32:],
        Parameters={"Name": "v2", "Type": "CLOUD_FORMATION_TEMPLATE",
                    "Info": {"ImportFromPhysicalId": second_src}})["ProvisioningArtifactDetail"]
    v2 = added["Id"]
    assert re.fullmatch(r"pa-[a-z0-9]{13}", v2) and v2 != v1, f"second version id {v2!r}"
    # A version imported from a stack is copied in the background before it can be launched.
    ready = _poll(lambda: sc.describe_provisioning_artifact(ProductId=prod_id,
                                                            ProvisioningArtifactId=v2)["Status"],
                  lambda st: st in ("AVAILABLE", "FAILED"), "the second version's status")
    assert ready == "AVAILABLE", f"the second version ended {ready!r}"

    # The end user's own view of the product lists the new version beside the first.
    offered = _poll(lambda: {a["Id"]: a["Name"] for a in
                             user_sc.describe_product(Id=prod_id)["ProvisioningArtifacts"]},
                    lambda got: v2 in got, "the end user's product versions", 120.0)
    assert offered == {v1: "v1", v2: "v2"}, f"end user sees versions {offered!r}"

    upd = user_sc.update_provisioned_product(ProvisionedProductId=pp_id, ProductId=prod_id,
                                             ProvisioningArtifactId=v2, PathId=path_id,
                                             UpdateToken=n["pp"][-32:])["RecordDetail"]
    assert upd["RecordType"] == "UPDATE_PROVISIONED_PRODUCT", f"update record {upd!r}"
    end = _settle(user_sc, upd["RecordId"], "update record")
    assert (end["Status"], end["ProvisioningArtifactId"]) == ("SUCCEEDED", v2), (
        f"update ended {end['Status']!r} on {end.get('ProvisioningArtifactId')!r}: {end.get('RecordErrors')!r}")

    detail = user_sc.describe_provisioned_product(Id=pp_id)["ProvisionedProductDetail"]
    got = (detail["Status"], detail["ProvisioningArtifactId"], detail["LastRecordId"])
    assert got == ("AVAILABLE", v2, upd["RecordId"]), f"provisioned product after update {got!r}"
    stack = cf.describe_stacks(StackName=stack_arn)["Stacks"][0]
    got = (stack["StackId"], stack["StackStatus"],
           {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])})
    assert got == (stack_arn, "UPDATE_COMPLETE", {"Edition": "second"}), (
        f"the product's stack after the update was {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
