"""deploy-servicecatalog-cfn-provisioned-product-without-launch-path-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-servicecatalog-cfn-provisioned-product-without-launch-path-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "servicecatalog"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


# ---- Check-specific: the template, then run(). ----

_NO_PATH = (
    "No launch paths found for resource: <name> "
    "(Service: ServiceCatalog, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "GeneralServiceException",
)


def _end_user_policy(partition, region, account):
    """What a stack service role needs to launch a catalog product as its end user."""
    sc_stacks = f"arn:{partition}:cloudformation:{region}:{account}:stack/SC-*"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": [sc_stacks],
             "Action": ["cloudformation:CreateStack", "cloudformation:DeleteStack",
                        "cloudformation:UpdateStack", "cloudformation:DescribeStackEvents",
                        "cloudformation:SetStackPolicy", "cloudformation:ValidateTemplate",
                        "cloudformation:TagResource", "cloudformation:UntagResource"]},
            {"Effect": "Allow", "Resource": "*",
             "Action": ["cloudformation:DescribeStacks", "cloudformation:ListStacks",
                        "cloudformation:GetTemplateSummary", "servicecatalog:DescribeProduct",
                        "servicecatalog:DescribeProductView", "servicecatalog:ListLaunchPaths",
                        "servicecatalog:DescribeProvisioningParameters",
                        "servicecatalog:ProvisionProduct", "servicecatalog:TagResource",
                        "servicecatalog:UntagResource", "servicecatalog:DescribeRecord",
                        "servicecatalog:DescribeProvisionedProduct",
                        "servicecatalog:TerminateProvisionedProduct",
                        "servicecatalog:UpdateProvisionedProduct"]},
            # Service Catalog keeps each version's template as a tagged object of its own.
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
             "Condition": {"StringEquals": {
                 "s3:ExistingObjectTag/servicecatalog:provisioning": "true"}}},
        ],
    })


def _end_user_role(ctx, iam, name, partition):
    """A role CloudFormation and this account can assume; removed after everything using it."""
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole",
         "Principal": {"Service": "cloudformation.amazonaws.com"}},
        {"Effect": "Allow", "Action": "sts:AssumeRole",
         "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}},
    ]}
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": name}])["Role"]

    def _remove():
        for call in (lambda: iam.delete_role_policy(RoleName=name, PolicyName="end-user"),
                     lambda: iam.delete_role(RoleName=name)):
            try:
                call()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchEntity":
                    raise

    ctx.on_cleanup(_remove)
    iam.put_role_policy(RoleName=name, PolicyName="end-user",
                        PolicyDocument=_end_user_policy(partition, ctx.region, ctx.account))
    return role["Arn"]


def _role_catalog_client(ctx, role_arn, stack_id):
    """A Service Catalog client signed as the role, returned once the role can read ``stack_id``."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-end-user")
            keys = c["Credentials"]
            creds = {"aws_access_key_id": keys["AccessKeyId"],
                     "aws_secret_access_key": keys["SecretAccessKey"],
                     "aws_session_token": keys["SessionToken"]}
            ctx.client("cloudformation", creds=creds).describe_stacks(StackName=stack_id)
            return ctx.client("servicecatalog", creds=creds)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        # No API reports IAM propagation; the bounded AccessDenied retry is the wait.
        time.sleep(min(2.0 * 2 ** attempt, 16.0))
    raise AssertionError("unreachable")


def _blueprint():
    """A version template with no resource outside CloudFormation."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Placeholder": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
    })


def _shelf(n, blueprint_id, role_arn):
    """A portfolio offering one product to the role, and a second product no portfolio holds."""
    def product(name):
        return {"Type": "AWS::ServiceCatalog::CloudFormationProduct", "Properties": {
            "Name": name, "Owner": "sim2real-platform",
            "ProvisioningArtifactParameters": [{
                "Name": "base", "Type": "CLOUD_FORMATION_TEMPLATE",
                "Info": {"ImportFromPhysicalId": blueprint_id}}]}}

    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Shelf": {"Type": "AWS::ServiceCatalog::Portfolio", "Properties": {
                "DisplayName": n["shelf"], "ProviderName": "sim2real-platform"}},
            "Offered": product(n["offered"]),
            "Unshelved": product(n["unshelved"]),
            "ShelfOffered": {"Type": "AWS::ServiceCatalog::PortfolioProductAssociation",
                             "Properties": {"PortfolioId": {"Ref": "Shelf"},
                                            "ProductId": {"Ref": "Offered"}}},
            "ShelfUser": {"Type": "AWS::ServiceCatalog::PortfolioPrincipalAssociation",
                          "Properties": {"PortfolioId": {"Ref": "Shelf"}, "PrincipalType": "IAM",
                                         "PrincipalARN": role_arn}},
        },
        "Outputs": {"Offered": {"Value": {"Ref": "Offered"}},
                    "Unshelved": {"Value": {"Ref": "Unshelved"}}},
    })


def _order(product_id, name):
    """One provisioned product of ``product_id``; only the product differs between the stacks."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Order": {
            "Type": "AWS::ServiceCatalog::CloudFormationProvisionedProduct",
            "Properties": {"ProductId": product_id, "ProvisioningArtifactName": "base",
                           "ProvisionedProductName": name}}},
        "Outputs": {"OrderId": {"Value": {"Ref": "Order"}}},
    })


def _by_name(sc, *names):
    """``{name: [ids]}`` of the account's products in ``names``, from one pass over every page."""
    found = {}
    for p in paginate(sc, "scan_provisioned_products", "ProvisionedProducts",
                      AccessLevelFilter={"Key": "Account", "Value": "self"}):
        if p["Name"] in names:
            found.setdefault(p["Name"], []).append(p["Id"])
    return found


def _sc_id(value, prefix, what):
    """``value`` once it has a Service Catalog id's shape: ``prefix-`` and 13 [a-z0-9]."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-[a-z0-9]{{13}}", value), (
        f"{what} {value!r} is not a {prefix}- id")
    return value


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A provisioned product of a product in no portfolio of the stack role fails to create.

    The same order for a product the role's portfolio offers is provisioned, so the launch path
    alone decides; the refused order leaves no provisioned product behind.
    """
    cf = ctx.client("cloudformation")
    sc = ctx.client("servicecatalog")
    iam = ctx.client("iam")
    n = {k: ctx.unique_name(f"sim2real-scnolp-{k}-")
         for k in ("role", "bp", "cat", "okstack", "badstack", "shelf", "offered", "unshelved",
                   "ok", "bad")}

    blueprint_id = create_stack(ctx, cf, n["bp"], _blueprint())
    partition = blueprint_id.split(":")[1]
    role_arn = _end_user_role(ctx, iam, n["role"], partition)
    status = wait_stack(cf, blueprint_id)
    assert status == "CREATE_COMPLETE", f"blueprint stack ended {status!r}"
    shelf_id = create_stack(ctx, cf, n["cat"], _shelf(n, blueprint_id, role_arn))
    status = wait_stack(cf, shelf_id)
    assert status == "CREATE_COMPLETE", f"catalog stack ended {status!r}"
    ids = stack_outputs(cf, shelf_id)
    for key in ("Offered", "Unshelved"):
        _sc_id(ids.get(key), "prod", f"Ref of the {key} product")
    role_sc = _role_catalog_client(ctx, role_arn, blueprint_id)

    # Wait for the role's launch path to the offered product before ordering it.
    def offered_paths():
        try:
            return role_sc.describe_product(Id=ids["Offered"]).get("LaunchPaths", [])
        except ClientError as exc:
            return exc.response["Error"]
    paths = until(offered_paths, lambda p: isinstance(p, list) and len(p) == 1)
    assert [p.get("Name") for p in paths] == [n["shelf"]], f"offered launch paths {paths!r}"

    # Positive control: the identical order naming the offered product is provisioned.
    ok_id = create_stack(ctx, cf, n["okstack"], _order(ids["Offered"], n["ok"]), RoleARN=role_arn)
    bad_id = create_stack(ctx, cf, n["badstack"], _order(ids["Unshelved"], n["bad"]),
                          RoleARN=role_arn)
    status = wait_stack(cf, ok_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", f"control order stack ended {status!r}"
    ok_pp = _sc_id(stack_outputs(cf, ok_id)["OrderId"], "pp", "Ref of the control order")
    detail = role_sc.describe_provisioned_product(Id=ok_pp)["ProvisionedProductDetail"]
    got = (detail.get("Name"), detail.get("ProductId"), detail.get("Status"))
    assert got == (n["ok"], ids["Offered"], "AVAILABLE"), f"control provisioned product {got!r}"

    status = wait_stack(cf, bad_id, timeout_s=600.0)
    assert status == "ROLLBACK_COMPLETE", f"order without a launch path ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Order")
    got = handler_reason(reason, ctx.account, ids["Unshelved"], n["bad"])
    assert got == _NO_PATH, f"handler reason {got!r}, expected {_NO_PATH!r}"

    # The account lists the control's provisioned product and none under the refused name.
    # One pass bounds the absence: the listing that shows the control is the one read for the
    # refused name.
    listed = until(lambda: _by_name(sc, n["ok"], n["bad"]), lambda m: n["ok"] in m)
    got = (listed.get(n["ok"]), listed.get(n["bad"], []))
    assert got == ([ok_pp], []), f"listed (control, refused) as {got!r}, expected ([control], [])"

    for stack_id in (bad_id, ok_id, shelf_id, blueprint_id):
        delete_stack(cf, stack_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
