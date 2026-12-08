"""android-sdk-without-invoker-package-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "android-sdk-without-invoker-package-rejected"
GROUP = "sdk-generation"
SERVICES = ["apigateway"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetSdk for android refuses a request that omits invokerPackage with a BadRequestException
    listing the four required parameters; the same request carrying all four generates the SDK.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/how-to-generate-sdk-cli.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-androidreq-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                                statusCode="200", responseTemplates={"application/json": "{}"})
    stage = "beta"
    ag.create_deployment(restApiId=api_id, stageName=stage)

    complete = {"groupId": "org.example.inventory", "invokerPackage": "org.example.inventory.client",
                "artifactId": "inventory-sdk", "artifactVersion": "1.0.0"}
    sdk = ag.get_sdk(restApiId=api_id, stageName=stage, sdkType="android", parameters=complete)
    blob = sdk["body"].read()
    assert blob[:2] == b"PK", f"the complete android request did not yield a zip; it starts {blob[:8]!r}"

    partial = {k: v for k, v in complete.items() if k != "invokerPackage"}
    got = _refusal(lambda: ag.get_sdk(restApiId=api_id, stageName=stage, sdkType="android",
                                      parameters=partial))
    required = "groupId, artifactId, artifactVersion and invokerPackage"
    assert got == ("BadRequestException", f"You must supply {required} for Android SDK generation"), (
        f"omitting invokerPackage drew {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
