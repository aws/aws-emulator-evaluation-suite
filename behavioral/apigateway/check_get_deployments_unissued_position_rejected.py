"""get-deployments-unissued-position-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-deployments-unissued-position-rejected"
GROUP = "deployments"
SERVICES = ["apigateway"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn()`` raises; a success fails, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got a success: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetDeployments refuses a position it never handed out, while the position it did hand out
    resumes the same listing.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_GetDeployments.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-apigw-pos-"),
        description="sim2real deployment position",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    created = {ag.create_deployment(restApiId=api_id, description=f"snapshot {n}")["id"] for n in range(2)}

    first = ag.get_deployments(restApiId=api_id, limit=1)
    issued = first.get("position")
    assert issued, f"a one-item page of a two-deployment API handed out no position: {first!r}"
    rest = ag.get_deployments(restApiId=api_id, limit=1, position=issued)
    seen = {d["id"] for d in first.get("items", []) + rest.get("items", [])}
    assert seen == created, (
        f"the issued position resumed to {len(seen & created)} of the 2 created deployments"
    )

    forged = "sim2real-never-issued"
    got = _refusal(lambda: ag.get_deployments(restApiId=api_id, limit=1, position=forged))
    assert got == ("BadRequestException", "Invalid position parameter"), (
        f"a position never handed out answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
