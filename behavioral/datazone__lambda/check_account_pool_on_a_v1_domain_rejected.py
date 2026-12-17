"""account-pool-on-a-v1-domain-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "account-pool-on-a-v1-domain-rejected"
GROUP = "account-pools"
SERVICES = ["datazone", "lambda"]

_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

_RESOLVER = '''
LABEL = "%s"


def handler(event, context):
    request = event.get("operationRequest") or {}
    own_account = context.invoked_function_arn.split(":")[4]
    if "listAuthorizedAccountsRequest" in request:
        member = {"awsAccountId": own_account, "awsAccountName": LABEL,
                  "supportedRegions": [context.invoked_function_arn.split(":")[3]]}
        return {"operationResponse": {"listAuthorizedAccountsResponse": {"items": [member]}}}
    if "validateAccountAuthorizationRequest" in request:
        return {"operationResponse": {"validateAccountAuthorizationResponse": {"authResult": "GRANT"}}}
    raise ValueError("unsupported operation request: %%s" %% sorted(request))
'''


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _trust(service, *extra):
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service},
        "Action": ["sts:AssumeRole", *extra]}]})


def _drop_role(iam, name):
    for page in iam.get_paginator("list_attached_role_policies").paginate(RoleName=name):
        for policy in page["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=name, PolicyArn=policy["PolicyArn"])
    for page in iam.get_paginator("list_role_policies").paginate(RoleName=name):
        for policy_name in page["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy_name)
    iam.delete_role(RoleName=name)


def _new_role(ctx, iam, prefix, trust, statements=None, managed=None):
    name = ctx.unique_name(prefix)
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="scoped", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
    if managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=managed)
    return arn


def _package(label):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("resolver.py", _RESOLVER % label)
    return buf.getvalue()


def _domain_ids(dz):
    return {d["id"] for page in dz.get_paginator("list_domains").paginate() for d in page["items"]}


def _remove_domain(dz, domain_id):
    """Delete the domain and wait until it is no longer listed, so its roles outlive it."""
    _teardown(lambda: dz.delete_domain(identifier=domain_id, skipDeletionCheck=True),
              "ResourceNotFoundException")()
    deadline = time.monotonic() + 300
    while domain_id in _domain_ids(dz):
        if time.monotonic() > deadline:
            raise AssertionError("domain still listed 300s after DeleteDomain")
        time.sleep(2)


def _create_domain(ctx, dz, version, exec_role, service_role=None):
    """Create a domain of ``version``, retrying while its fresh roles are not yet assumable."""
    extra = {"serviceRole": service_role} if service_role else {}
    for attempt in range(8):
        try:
            return dz.create_domain(
                name=ctx.unique_name("sim2real-xsvc-dzv1-"), domainVersion=version,
                domainExecutionRole=exec_role, tags={"sim2real": CHECK}, **extra,
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException") \
                    or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """CreateAccountPool refuses a custom Lambda handler pool on a DataZone (V1) domain, while the
    identical request on a SageMaker Unified Studio (V2) domain creates the pool.

    Reference: https://docs.aws.amazon.com/sagemaker-unified-studio/latest/adminguide/account-pools-considerations.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    dz = ctx.client("datazone")

    fn_role = _new_role(ctx, iam, "sim2real-xsvc-dzv1-fn-", _trust("lambda.amazonaws.com"),
                        managed=_EXEC_POLICY)
    fn = ctx.unique_name("sim2real-xsvc-dzv1-")
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="resolver.handler", Role=fn_role,
                Code={"ZipFile": _package("unused")}, Timeout=15, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # The execution role becomes assumable by Lambda shortly after create_role.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    dz_trust = _trust("datazone.amazonaws.com", "sts:TagSession", "sts:SetContext")
    exec_role = _new_role(ctx, iam, "sim2real-xsvc-dzv1-exec-", dz_trust,
                          [{"Effect": "Allow", "Action": "datazone:GetDomain", "Resource": "*"}])
    service_role = _new_role(ctx, iam, "sim2real-xsvc-dzv1-svc-",
                             _trust("datazone.amazonaws.com"),
                             [{"Effect": "Allow", "Action": "datazone:GetDomain", "Resource": "*"}])
    invoke_role = _new_role(ctx, iam, "sim2real-xsvc-dzv1-inv-", dz_trust,
                            [{"Effect": "Allow", "Action": "lambda:InvokeFunction",
                              "Resource": fn_arn}])
    source = {"customAccountPoolHandler": {"lambdaFunctionArn": fn_arn,
                                           "lambdaExecutionRoleArn": invoke_role}}
    pool_name = ctx.unique_name("handler pool ").replace("-", " ")

    v2 = _create_domain(ctx, dz, "V2", exec_role, service_role)["id"]
    ctx.on_cleanup(lambda: _remove_domain(dz, v2))
    control = dz.create_account_pool(domainIdentifier=v2, name=pool_name,
                                     resolutionStrategy="MANUAL", accountSource=source)
    control_id = control["id"]
    ctx.on_cleanup(_teardown(
        lambda: dz.delete_account_pool(domainIdentifier=v2, identifier=control_id),
        "ResourceNotFoundException"))
    read = dz.get_account_pool(domainIdentifier=v2, identifier=control_id)
    assert read["accountSource"] == source, f"the V2 pool reads back {read['accountSource']!r}"

    v1 = _create_domain(ctx, dz, "V1", exec_role)["id"]
    ctx.on_cleanup(lambda: _remove_domain(dz, v1))
    got = _refusal(lambda: dz.create_account_pool(
        domainIdentifier=v1, name=pool_name, resolutionStrategy="MANUAL", accountSource=source))
    expected = ("ValidationException", "API not supported for domain version")
    assert got == expected, f"a pool on a V1 domain: got {got!r}, expected {expected!r}"
    listing = _refusal(lambda: dz.list_account_pools(domainIdentifier=v1))
    assert listing == expected, f"listing pools of the V1 domain answered {listing!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
