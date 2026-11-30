"""refarch-glue-get-branch-distinguishes-missing-repository-from-missing-branch."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-glue-get-branch-distinguishes-missing-repository-from-missing-branch"
GROUP = 'rejection'
SERVICES = ['codecommit']


@tags('axis:rejection', 'cap:c1', 'concern:negative-classes', 'plane:control')
def run(ctx) -> None:
    """GetBranch codes three absences differently: a repository that was never created, one that
    existed and was just deleted, and a branch missing from a repository that is still there — so
    an operator is never pointed at the wrong missing resource.
    """
    cc = ctx.client('codecommit')

    # Leg 1: the repository itself was never created.
    ghost = ctx.unique_name('sim2real-refarch-glue-ghost-')
    code, message = _error(lambda: cc.get_branch(repositoryName=ghost, branchName='main'))
    expected_ghost_message = f'{ghost} for {ctx.account}'
    assert (code, message) == ('RepositoryDoesNotExistException', expected_ghost_message), (
        f'GetBranch on a repository that was never created raised {code!r}: {message!r}, expected '
        f'RepositoryDoesNotExistException: {expected_ghost_message!r} — the absent REPOSITORY must '
        f'be named, not the branch, or the operator goes looking for a bad revision in a repository '
        f'that does not exist'
    )

    # The repository exists, but has no commits and so no branches.
    name = ctx.unique_name('sim2real-refarch-glue-repo-')
    cc.create_repository(repositoryName=name, tags={'sim2real': CHECK})
    ctx.on_cleanup(lambda: cc.delete_repository(repositoryName=name))

    code, message = _error(lambda: cc.get_branch(repositoryName=name, branchName='main'))
    assert (code, message) == ('BranchDoesNotExistException', ''), (
        f'GetBranch for main on a repository with no commits raised {code!r}: {message!r}, expected '
        f"BranchDoesNotExistException: '' — the repository exists, so any other code points the "
        f'operator at the wrong missing resource'
    )

    # The effect is absent, through an operation that must NOT raise for the same state.
    assert _branches(cc, name) == [], (
        f'the repository lists branches {_branches(cc, name)!r} after a failed GetBranch — a failed '
        f'branch read must not create a branch'
    )

    # A second branch name, to show the code is about absence and not about the literal "main".
    code, message = _error(lambda: cc.get_branch(repositoryName=name, branchName='develop'))
    assert (code, message) == ('BranchDoesNotExistException', ''), (
        f'GetBranch for develop raised {code!r}: {message!r}, expected BranchDoesNotExistException: '
        f"'' — the code reports that the named ref is absent, not something special about main"
    )

    # Positive control: the identical call, after the one thing that was missing exists.
    commit = cc.put_file(repositoryName=name, branchName='main', filePath='etl.py',
                         fileContent=b'print("sim2real etl")\n', commitMessage='seed')
    branch = cc.get_branch(repositoryName=name, branchName='main')['branch']
    assert branch['branchName'] == 'main', (
        f'the control GetBranch returned branchName {branch["branchName"]!r}, expected main'
    )
    assert branch['commitId'] == commit['commitId'], (
        f'the control GetBranch reports commit {branch["commitId"]!r}, expected the '
        f'{commit["commitId"]!r} the seeding commit created — the control proves GetBranch resolves '
        f'real branches, which is what makes the rejection above evidence of absence'
    )
    # develop is still absent, so the control did not simply make every branch name resolve.
    code, message = _error(lambda: cc.get_branch(repositoryName=name, branchName='develop'))
    assert (code, message) == ('BranchDoesNotExistException', ''), (
        f'after seeding main, GetBranch for develop raised {code!r}: {message!r}, expected '
        f"BranchDoesNotExistException: '' — one commit must create exactly one branch"
    )

    # Leg 3: delete the repository that main just resolved in. The SAME branch name on the SAME
    # identifier must now report the repository missing, not the branch — proving the diagnosis
    # tracks the repository's existence rather than some cached fact about main having resolved.
    cc.delete_repository(repositoryName=name)
    code, message = _error(lambda: cc.get_branch(repositoryName=name, branchName='main'))
    expected_deleted_message = f'{name} for {ctx.account}'
    assert (code, message) == ('RepositoryDoesNotExistException', expected_deleted_message), (
        f'GetBranch for main on a just-deleted repository raised {code!r}: {message!r}, expected '
        f'RepositoryDoesNotExistException: {expected_deleted_message!r} — once the repository itself '
        f'is gone the diagnosis must point at the repository, not the branch that resolved a moment '
        f'ago'
    )


def _branches(cc, name: str) -> list:
    out: list = []
    if cc.can_paginate('list_branches'):
        for page in cc.get_paginator('list_branches').paginate(repositoryName=name):
            out.extend(page['branches'])
    else:
        out = cc.list_branches(repositoryName=name)['branches']
    return sorted(out)


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response['Error']['Code'], exc.response['Error'].get('Message', '')
    raise AssertionError(f'the call SUCCEEDED and returned {result!r}; real AWS rejects it')


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
