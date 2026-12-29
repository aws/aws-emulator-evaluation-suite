"""compute-environment-image-id-override-past-256-refused."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'compute-environment-image-id-override-past-256-refused'
GROUP = 'compute-environment'
SERVICES = ['batch']

_AT_BOUND_AMI = "ami-" + "0" * 251 + "1"
_PAST_BOUND_AMI = "ami-" + "0" * 252 + "1"
_REFUSAL = (
    "Error executing request, Exception : Ec2Configuration[].ImageIdOverride length must not be "
    "greater than 256, RequestId: "
)
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_REQUEST_ID = re.compile(f"^{_UUID}$")


def _template_absent(template: str, request_id: str) -> re.Pattern[str]:
    """The refusal for an absent launch template: EC2's answer, carrying EC2's own request id."""
    return re.compile(
        re.escape(
            "Error executing request, Exception : The specified launch template, with template name "
            f"{template}, does not exist. (Service: AmazonEC2; Status Code: 400; Error Code: "
            "InvalidLaunchTemplateName.NotFoundException; Request ID: "
        )
        + _UUID
        + re.escape(f"; Proxy: null), RequestId: {request_id}")
    )


def _remove_if_created(batch, name: str, budget_s: float) -> None:
    """Disable and delete ``name`` only if a refused create was accepted, waiting until it is gone."""
    found = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    if not found:
        return
    deadline = time.monotonic() + budget_s
    batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
    while True:
        envs = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
        if not envs:
            return
        if envs[0]["state"] == "DISABLED" and envs[0]["status"] in ("VALID", "INVALID"):
            batch.delete_compute_environment(computeEnvironment=name)
        if time.monotonic() > deadline:
            raise AssertionError(f"compute environment still present after {budget_s}s of teardown")
        time.sleep(2)


def _refusal(batch, request: dict) -> tuple[str, str, str]:
    """Send ``request`` and return the refusal's code, message and request id."""
    try:
        created = batch.create_compute_environment(**request)
    except ClientError as exc:
        request_id = exc.response["ResponseMetadata"].get("RequestId", "")
        assert _REQUEST_ID.match(request_id), f"the refusal carries no UUID request id: {request_id!r}"
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"], request_id
    raise AssertionError(f"a request that cannot be served was accepted: {created!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateComputeEnvironment answers ClientException for an ec2Configuration imageIdOverride
    of 257 characters, one past its 256-character bound, while 256 characters pass that check and
    the identical request is refused only for its absent launch template; neither creates anything.
    """
    batch = ctx.client("batch")
    name = ctx.unique_name("sim2real-behav-amiovr-")
    template = ctx.unique_name("sim2real-behav-amiovr-lt-")

    def request(image_id: str) -> dict:
        return {
            "computeEnvironmentName": name,
            "type": "MANAGED",
            "state": "ENABLED",
            "computeResources": {
                "type": "EC2",
                "minvCpus": 0,
                "maxvCpus": 1,
                "instanceTypes": ["m5.large"],
                "instanceRole": f"arn:aws:iam::{ctx.account}:instance-profile/{name}-absent",
                "subnets": ["subnet-0123456789abcdef0"],
                "securityGroupIds": ["sg-0123456789abcdef0"],
                "launchTemplate": {"launchTemplateName": template},
                "ec2Configuration": [{"imageType": "ECS_AL2023", "imageIdOverride": image_id}],
            },
            "tags": {"sim2real": CHECK},
        }

    ctx.on_cleanup(lambda: _remove_if_created(batch, name, 600.0))

    code, message, request_id = _refusal(batch, request(_AT_BOUND_AMI))
    assert code == "ClientException" and _template_absent(template, request_id).fullmatch(message), (
        f"expected a 256-character imageIdOverride to pass the length check and be refused for the "
        f"absent launch template, got {code!r}: {message!r}"
    )

    code, message, request_id = _refusal(batch, request(_PAST_BOUND_AMI))
    assert (code, message) == ("ClientException", _REFUSAL + request_id), (
        f"expected ClientException with the 256-character bound message ending in this call's "
        f"request id, got {code!r}: {message!r}"
    )
    left = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    assert left == [], f"the refused requests left {len(left)} compute environment(s) under its name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
