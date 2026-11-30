"""get-workload-access-token-deleted-identity-refused."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-workload-access-token-deleted-identity-refused"
GROUP = "identity-tokens"
SERVICES = ["bedrock-agentcore"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetWorkloadAccessToken refuses a never-registered or deleted workload identity name with
    AccessDeniedException, mints a token while the identity exists and again once it is re-created.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    name = ctx.unique_name("sim2real-wit-")

    _create_identity(control, name)
    ctx.on_cleanup(_teardown(lambda: control.delete_workload_identity(name=name),
                             "ResourceNotFoundException"))

    expected = ("AccessDeniedException", "Workload Identity does not belong to caller account")
    never = ctx.unique_name("sim2real-wit-none-")
    unregistered = _error(lambda: data.get_workload_access_token(workloadName=never))
    assert unregistered == expected, (
        f"expected {expected!r} for a never-registered identity, got {unregistered!r}"
    )

    first = data.get_workload_access_token(workloadName=name)["workloadAccessToken"]
    assert isinstance(first, str) and first, "positive control: no token for a registered identity"

    control.delete_workload_identity(name=name)
    gone = _error(lambda: control.get_workload_identity(name=name))
    assert gone[0] == "ResourceNotFoundException", (
        f"GetWorkloadIdentity after delete should be ResourceNotFoundException, got {gone!r}"
    )

    refused = _error(lambda: data.get_workload_access_token(workloadName=name))
    assert refused == expected, f"expected {expected!r} for a deleted identity, got {refused!r}"

    # Restoring the identity under the same name makes the identical call succeed again.
    _create_identity(control, name)
    again = data.get_workload_access_token(workloadName=name)["workloadAccessToken"]
    assert isinstance(again, str) and again, "no token after the identity was re-created"


def _create_identity(control, name):
    created = control.create_workload_identity(name=name, tags={"sim2real": CHECK})
    assert created["name"] == name, f"CreateWorkloadIdentity echoed {created['name']!r}, sent {name!r}"


def _error(fn):
    """The (code, message) of the ClientError fn raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {sorted(result)!r}")


def _teardown(undo, *not_found):
    """A cleanup running undo() that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
