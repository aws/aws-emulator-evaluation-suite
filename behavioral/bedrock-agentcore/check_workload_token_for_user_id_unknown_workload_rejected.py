"""workload-token-for-user-id-unknown-workload-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "workload-token-for-user-id-unknown-workload-rejected"
GROUP = "identity"
SERVICES = ["bedrock-agentcore"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {sorted(answer)!r}")


def _drop_identity(control, name):
    try:
        control.delete_workload_identity(name=name)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A user-scoped workload token is minted only for a workload identity the account holds: a name
    never created, and a deleted one, answer AccessDeniedException on the data plane, while the
    deleted identity's control-plane read answers ResourceNotFoundException.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    live = ctx.unique_name("sim2real-wl-live")
    absent = ctx.unique_name("sim2real-wl-absent")
    user = "sim2real-end-user"

    control.create_workload_identity(name=live, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda n=live: _drop_identity(control, n))

    minted = data.get_workload_access_token_for_user_id(workloadName=live, userId=user)
    token = minted["workloadAccessToken"]
    assert isinstance(token, str) and 32 <= len(token) <= 131072 and not any(c.isspace() for c in token), (
        f"the live workload identity minted a {type(token).__name__} that is not an opaque token string"
    )
    refused = ("AccessDeniedException", "Workload Identity does not belong to caller account")
    got = _refusal(lambda: data.get_workload_access_token_for_user_id(workloadName=absent, userId=user))
    assert got == refused, f"a workload name never created answered {got!r}, expected {refused!r}"

    control.delete_workload_identity(name=live)
    code, message = _refusal(lambda: control.get_workload_identity(name=live))
    assert code == "ResourceNotFoundException", f"the deleted identity read answered {code!r}"
    assert message.startswith("WorkloadIdentity with id ") and message.endswith(" not found."), (
        f"the deleted identity read's message has an unexpected form: {message!r}"
    )
    after = _refusal(lambda: data.get_workload_access_token_for_user_id(workloadName=live, userId=user))
    assert after == refused, f"the deleted workload identity answered {after!r}, expected {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
