"""deployment-config-members-read-back-per-compute-platform."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-config-members-read-back-per-compute-platform"
GROUP = "relation"
SERVICES = ["codedeploy"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed_names(cd) -> list[str]:
    pages = cd.get_paginator("list_deployment_configs").paginate()
    return [n for page in pages for n in page["deploymentConfigsList"]]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetDeploymentConfig returns each member CreateDeploymentConfig set, value for value: an ECS
    linear shift, a Lambda all-at-once shift and a Server host count with a zonal rollout. Each
    create returns a UUID id the read repeats, and the paged ListDeploymentConfigs names each once.
    """
    cd = ctx.client("codedeploy")

    specs = {
        "ECS": {
            "trafficRoutingConfig": {
                "type": "TimeBasedLinear",
                "timeBasedLinear": {"linearPercentage": 20, "linearInterval": 3},
            },
        },
        "Lambda": {
            "trafficRoutingConfig": {"type": "AllAtOnce"},
        },
        "Server": {
            "minimumHealthyHosts": {"type": "HOST_COUNT", "value": 2},
            "zonalConfig": {
                "firstZoneMonitorDurationInSeconds": 90,
                "monitorDurationInSeconds": 45,
                "minimumHealthyHostsPerZone": {"type": "HOST_COUNT", "value": 1},
            },
        },
    }

    created: dict[str, tuple[str, str]] = {}
    for platform, members in specs.items():
        name = ctx.unique_name(f"sim2real-cdcfg-{platform.lower()}-")
        resp = cd.create_deployment_config(
            deploymentConfigName=name, computePlatform=platform, **members
        )
        ctx.on_cleanup(
            _teardown(lambda n=name: cd.delete_deployment_config(deploymentConfigName=n),
                      "DeploymentConfigDoesNotExistException")
        )
        config_id = resp["deploymentConfigId"]
        assert isinstance(config_id, str) and _UUID.fullmatch(config_id), (
            f"CreateDeploymentConfig for {platform} returned a deploymentConfigId that is not a "
            f"lowercase UUID ({type(config_id).__name__}, {len(str(config_id))} characters)"
        )
        created[name] = (platform, config_id)

    for name, (platform, config_id) in created.items():
        info = cd.get_deployment_config(deploymentConfigName=name)["deploymentConfigInfo"]
        assert info["deploymentConfigName"] == name, (
            f"GetDeploymentConfig named {info['deploymentConfigName']!r}, expected {name!r}"
        )
        assert info["deploymentConfigId"] == config_id, (
            f"the {platform} configuration reads back with a different deploymentConfigId "
            "than its create returned"
        )
        assert info["computePlatform"] == platform, (
            f"{name!r} reads back with computePlatform {info.get('computePlatform')!r}, "
            f"expected {platform!r}"
        )
        for member, value in specs[platform].items():
            assert info.get(member) == value, (
                f"{platform} configuration member {member} read back as {info.get(member)!r}, "
                f"expected {value!r}"
            )

    listed = _listed_names(cd)
    for name in created:
        assert listed.count(name) == 1, (
            f"ListDeploymentConfigs lists {name!r} {listed.count(name)} times, expected once"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
