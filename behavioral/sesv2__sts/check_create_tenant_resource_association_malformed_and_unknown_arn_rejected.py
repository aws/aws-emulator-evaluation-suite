"""create-tenant-resource-association-malformed-and-unknown-arn-rejected."""
from __future__ import annotations

from typing import Callable

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-tenant-resource-association-malformed-and-unknown-arn-rejected"
GROUP = "error-semantics"
SERVICES = ["sesv2", "sts"]


def _error(fn: Callable[[], object]) -> tuple[str, str]:
    """(Error.Code, Error.Message) the call is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected the call to be rejected, but it succeeded: {result!r}")


def _teardown(undo: Callable[[], object], *not_found: str) -> Callable[[], None]:
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _configuration_set_arn(ctx, name: str) -> str:
    account = ctx.client("sts").get_caller_identity()["Account"]
    return f"arn:aws:ses:{ctx.region}:{account}:configuration-set/{name}"


def _tenant_resource_arns(sesv2, tenant_name: str) -> set[str]:
    arns: set[str] = set()
    token = None
    while True:
        kwargs = {"TenantName": tenant_name}
        if token:
            kwargs["NextToken"] = token
        page = sesv2.list_tenant_resources(**kwargs)
        arns.update(r["ResourceArn"] for r in page.get("TenantResources", []))
        token = page.get("NextToken")
        if not token:
            return arns


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateTenantResourceAssociation rejects a non-ARN string with BadRequestException and an
    unknown configuration set's ARN with NotFoundException naming it, leaving ListTenantResources
    empty; ListResourceTenants refuses that ARN alike, and a real one becomes its only resource.
    """
    sesv2 = ctx.client("sesv2")
    tenant_name = ctx.unique_name("sim2real-sesv2-tenant-")
    missing_cfg_name = ctx.unique_name("sim2real-sesv2-cfgset-absent-")
    present_cfg_name = ctx.unique_name("sim2real-sesv2-cfgset-present-")

    sesv2.create_tenant(TenantName=tenant_name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: sesv2.delete_tenant(TenantName=tenant_name), "NotFoundException"))

    not_an_arn = ctx.unique_name("sim2real-sesv2-plain-token-")
    code, message = _error(
        lambda: sesv2.create_tenant_resource_association(
            TenantName=tenant_name, ResourceArn=not_an_arn
        )
    )
    assert code == "BadRequestException", f"expected BadRequestException, got {code!r}: {message!r}"
    expected_malformed_msg = "Provided resource identifier is not an SES resource"
    assert message == expected_malformed_msg, f"expected {expected_malformed_msg!r}, got {message!r}"

    missing_arn = _configuration_set_arn(ctx, missing_cfg_name)
    code, message = _error(
        lambda: sesv2.create_tenant_resource_association(
            TenantName=tenant_name, ResourceArn=missing_arn
        )
    )
    assert code == "NotFoundException", f"expected NotFoundException, got {code!r}: {message!r}"
    expected_missing_msg = f"Configuration set <{missing_cfg_name}> does not exist:"
    assert message == expected_missing_msg, f"expected {expected_missing_msg!r}, got {message!r}"

    tenant_resources = _tenant_resource_arns(sesv2, tenant_name)
    assert tenant_resources == set(), (
        f"expected no resources associated after two rejected calls, got {tenant_resources!r}"
    )

    code, message = _error(lambda: sesv2.list_resource_tenants(ResourceArn=missing_arn))
    assert code == "NotFoundException", (
        f"expected ListResourceTenants to raise NotFoundException for the same missing ARN, "
        f"got {code!r}: {message!r}"
    )
    assert message == expected_missing_msg, f"expected {expected_missing_msg!r}, got {message!r}"

    sesv2.create_configuration_set(
        ConfigurationSetName=present_cfg_name, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(
        _teardown(
            lambda: sesv2.delete_configuration_set(ConfigurationSetName=present_cfg_name),
            "NotFoundException",
        )
    )
    present_arn = _configuration_set_arn(ctx, present_cfg_name)

    sesv2.create_tenant_resource_association(TenantName=tenant_name, ResourceArn=present_arn)
    ctx.on_cleanup(
        _teardown(
            lambda: sesv2.delete_tenant_resource_association(
                TenantName=tenant_name, ResourceArn=present_arn
            ),
            "NotFoundException",
        )
    )

    tenant_resources_after = _tenant_resource_arns(sesv2, tenant_name)
    assert tenant_resources_after == {present_arn}, (
        f"expected exactly {{{present_arn!r}}} associated, got {tenant_resources_after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
