"""built-in-configs-of-every-compute-platform-refuse-deletion-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'built-in-configs-of-every-compute-platform-refuse-deletion-rejected'
GROUP = 'deployment-config'
SERVICES = ['codedeploy']

# One built-in configuration per compute platform: Server, Lambda and ECS.
_BUILT_INS = {
    "CodeDeployDefault.HalfAtATime": "Server",
    "CodeDeployDefault.LambdaAllAtOnce": "Lambda",
    "CodeDeployDefault.ECSAllAtOnce": "ECS",
}


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteDeploymentConfig refuses a built-in config of each compute platform with
    InvalidOperationException and each stays readable, while a custom config of that platform deletes.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_DeleteDeploymentConfig.html
    """
    cd = ctx.client("codedeploy")

    for built_in, platform in _BUILT_INS.items():
        own = ctx.unique_name(f"sim2real-cdcfg-{platform.lower()}-")
        if platform == "Server":
            spec = {"minimumHealthyHosts": {"type": "HOST_COUNT", "value": 0}}
        else:
            spec = {"trafficRoutingConfig": {"type": "AllAtOnce"}}
        cd.create_deployment_config(deploymentConfigName=own, computePlatform=platform, **spec)
        ctx.on_cleanup(_teardown(
            lambda n=own: cd.delete_deployment_config(deploymentConfigName=n),
            "DeploymentConfigDoesNotExistException",
        ))

        # Legal neighbour: a custom config of the same platform deletes and is then gone.
        cd.delete_deployment_config(deploymentConfigName=own)
        gone = _refusal(lambda n=own: cd.get_deployment_config(deploymentConfigName=n))
        assert gone == (
            "DeploymentConfigDoesNotExistException",
            f"No deployment configuration found for name: {own}",
        ), f"reading the deleted {platform} config {own!r} answered {gone!r}"

        refused = _refusal(lambda b=built_in: cd.delete_deployment_config(deploymentConfigName=b))
        assert refused == (
            "InvalidOperationException",
            "Can not delete a predefined deployment configuration",
        ), f"deleting built-in {built_in!r} answered {refused!r}"

        info = cd.get_deployment_config(deploymentConfigName=built_in)["deploymentConfigInfo"]
        assert info.get("deploymentConfigName") == built_in, (
            f"{built_in!r} read back as {info.get('deploymentConfigName')!r} after the refused delete"
        )
        assert info.get("computePlatform") == platform, (
            f"{built_in!r} reports computePlatform {info.get('computePlatform')!r}, expected {platform!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
