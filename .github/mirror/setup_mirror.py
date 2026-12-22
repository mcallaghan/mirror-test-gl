# /// script
# requires-python = ">=3.11"
# dependencies = ["pynacl>=1.5"]
#
# [tool.uv]
# exclude-newer = "P5D"
# ///
"""Set up this project's read-only mirror between GitHub and PIK GitLab.

The primary host and both repository paths are read from mirror.json next to this
script, which Copier renders from the project's answers. Run from anywhere inside the
project after the first commit:

    uv run .github/mirror/setup_mirror.py [--create] [--https]

The primary repository must be public. If it does not exist, the script offers to
create it as a public repository (--create answers yes without asking), adds it as the
'origin' remote, and pushes the current branch and all tags at the end.

The mirror repository on the other host is created as a public repository if it does
not exist. An existing one must be public and hold no commits outside the primary's
history, because mirroring overwrites it. The script describes the mirror as read-only,
adds the 'mirror' topic, and switches off issues and the wiki on both hosts, projects
on GitHub and merge requests on GitLab.

For a GitHub primary, the workflow .github/workflows/mirror-to-gitlab.yml pushes to the
mirror. The script generates an SSH key pair with ssh-keygen, adds the public key to the
mirror as a deploy key with write access, and stores the private key as the primary's
GITLAB_MIRROR_KEY secret. Each run replaces the key pair. If the primary has commits,
the script then starts the workflow once.

For a GitLab primary, a GitLab push mirror pushes to GitHub over SSH on port 443,
because PIK GitLab cannot reach GitHub on port 22. The script creates or updates the
push mirror with GitHub's published host keys, and adds the public key GitLab generates
for it to the GitHub mirror as a deploy key with write access. If the primary has
commits, the script then starts the push mirror once.

Only the deploy key the mirror is pushed with may change the mirror's refs. On a GitHub
mirror, two rulesets block creating, updating and deleting all branches and all tags
for everyone except deploy keys. On a GitLab mirror, every other protection rule is
removed, all branches are protected with push and force push allowed only for the
deploy key, and all tags are protected with creation allowed only for the deploy key.
These settings are applied before the first sync starts.

Tokens are read from $GITHUB_TOKEN or $GH_TOKEN and from $GITLAB_TOKEN, falling back to
the GitHub CLI (gh) and the GitLab CLI (glab) where those are installed.
"""

import argparse
import contextlib
import functools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from http import HTTPStatus
from pathlib import Path
from typing import NoReturn

from nacl.encoding import Base64Encoder
from nacl.public import PublicKey, SealedBox

GITLAB_DOMAIN = "gitlab.pik-potsdam.de"
GITHUB_SSH_HOST = "ssh.github.com:443"
USER_AGENT = "ecs-repo-template setup_mirror.py"

GITHUB_AUTH_HELP = """\
No GitHub token found. Either:
  - set GITHUB_TOKEN to a personal access token allowed to create and administer
    repositories in the target organisation, or
  - install the GitHub CLI (https://cli.github.com/) and run `gh auth login`."""

GITLAB_AUTH_HELP = f"""\
No GitLab token found. Either:
  - set GITLAB_TOKEN to a personal access token with the 'api' scope, created at
    https://{GITLAB_DOMAIN}/-/user_settings/personal_access_tokens, or
  - install the GitLab CLI and run `glab auth login --hostname {GITLAB_DOMAIN}`."""

FIND_GITHUB_REPO = """
query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) { visibility isEmpty }
}
"""
FIND_GITHUB_OWNER = """
query($login: String!) { repositoryOwner(login: $login) { id } }
"""
CREATE_GITHUB_REPO = """
mutation($input: CreateRepositoryInput!) {
  createRepository(input: $input) { repository { url } }
}
"""
FIND_GITHUB_SETTINGS = """
query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    id
    repositoryTopics(first: 100) { nodes { topic { name } } }
  }
}
"""
UPDATE_GITHUB_REPO = """
mutation($input: UpdateRepositoryInput!) {
  updateRepository(input: $input) { repository { url } }
}
"""
UPDATE_GITHUB_TOPICS = """
mutation($input: UpdateTopicsInput!) {
  updateTopics(input: $input) { repository { url } }
}
"""
FIND_GITHUB_RULESETS = """
query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    id
    rulesets(first: 100) { nodes { id name } }
  }
}
"""
CREATE_GITHUB_RULESET = """
mutation($input: CreateRepositoryRulesetInput!) {
  createRepositoryRuleset(input: $input) { ruleset { databaseId } }
}
"""
UPDATE_GITHUB_RULESET = """
mutation($input: UpdateRepositoryRulesetInput!) {
  updateRepositoryRuleset(input: $input) { ruleset { databaseId } }
}
"""
MIRROR_TOPIC = "mirror"
MIRROR_KEY_NAME = "GITLAB_MIRROR_KEY"
MIRROR_WORKFLOW = "mirror-to-gitlab.yml"
NO_PROMPT = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}


@dataclass(frozen=True)
class Repository:
    """A repository on GitHub or PIK GitLab."""

    host: str
    path: str

    @property
    def domain(self) -> str:
        """Return the host's domain name."""
        return "github.com" if self.host == "github" else GITLAB_DOMAIN

    @property
    def web_url(self) -> str:
        """Return the repository's web address."""
        return f"https://{self.domain}/{self.path}"

    def remote_url(self, *, https: bool) -> str:
        """Return the address git pushes to, over SSH unless https is set."""
        if https:
            return f"{self.web_url}.git"
        return f"git@{self.domain}:{self.path}.git"

    def matches(self, url: str) -> bool:
        """Check whether a git remote address points at this repository."""
        pattern = rf"{re.escape(self.domain)}[:/]{re.escape(self.path)}(?:\.git)?/?$"
        return re.search(pattern, url, re.IGNORECASE) is not None


@dataclass(frozen=True)
class RepositoryState:
    """What the host reports about an existing repository."""

    public: bool
    empty: bool


def fail(message: str) -> NoReturn:
    """Print a fatal error message and exit."""
    print(message)
    sys.exit(1)


def git(
    *args: str, check: bool = True, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    """Run git and return the completed process."""
    result = subprocess.run(
        ["git", *args], capture_output=True, text=True, check=False, env=env
    )
    if check and result.returncode != 0:
        fail(f"git {' '.join(args)} failed:\n{result.stderr.strip()}")
    return result


def token_from_cli(command: list[str]) -> str | None:
    """Return the token a CLI prints, or None if it is not installed or logged in."""
    if not shutil.which(command[0]):
        return None
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    token = result.stdout.strip()
    return token if result.returncode == 0 and token else None


@functools.cache
def github_token() -> str:
    """Find a GitHub token in the environment or the GitHub CLI."""
    token = (
        os.environ.get("GITHUB_TOKEN")
        or os.environ.get("GH_TOKEN")
        or token_from_cli(["gh", "auth", "token"])
    )
    return token or fail(GITHUB_AUTH_HELP)


@functools.cache
def gitlab_token() -> str:
    """Find a PIK GitLab token in the environment or the GitLab CLI."""
    token = os.environ.get("GITLAB_TOKEN") or token_from_cli(
        ["glab", "config", "get", "token", "--host", GITLAB_DOMAIN]
    )
    return token or fail(GITLAB_AUTH_HELP)


def send(request: urllib.request.Request, host: str) -> dict | list | None:
    """Send an API request; return the decoded JSON, or None for a 404."""
    try:
        with urllib.request.urlopen(request) as response:  # noqa: S310 (https URLs only)
            body = response.read()
    except urllib.error.HTTPError as error:
        if error.code == HTTPStatus.NOT_FOUND:
            return None
        detail = error.reason
        with contextlib.suppress(json.JSONDecodeError, OSError):
            content = json.load(error)
            detail = content.get("message") or content.get("error") or detail
        fail(f"{host} returned HTTP {error.code} for {request.full_url}: {detail}")
    return json.loads(body) if body else {}


def github_graphql(query: str, variables: dict) -> dict:
    """Send one GraphQL query to GitHub and return the 'data' field."""
    request = urllib.request.Request(
        "https://api.github.com/graphql",
        data=json.dumps({"query": query, "variables": variables}).encode(),
        headers={
            "Authorization": f"Bearer {github_token()}",
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
        },
    )
    result = send(request, "GitHub")
    if not isinstance(result, dict):
        fail("GitHub returned an unexpected GraphQL response.")
    errors = [e for e in result.get("errors", []) if e.get("type") != "NOT_FOUND"]
    if errors:
        fail(f"GitHub rejected the request: {errors[0]['message']}")
    return result["data"]


def github_rest(method: str, endpoint: str, data: dict | None = None) -> dict | None:
    """Call the GitHub REST API; return the decoded JSON, or None for a 404."""
    request = urllib.request.Request(
        f"https://api.github.com/{endpoint}",
        data=json.dumps(data).encode() if data is not None else None,
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {github_token()}",
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    result = send(request, "GitHub")
    if result is not None and not isinstance(result, dict):
        fail(f"GitHub returned an unexpected response for {endpoint}.")
    return result


def github_list(endpoint: str) -> list[dict]:
    """Fetch a GitHub REST list endpoint, up to 100 entries."""
    request = urllib.request.Request(
        f"https://api.github.com/{endpoint}?per_page=100",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {github_token()}",
            "User-Agent": USER_AGENT,
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    result = send(request, "GitHub")
    if not isinstance(result, list):
        fail(f"GitHub returned an unexpected response for {endpoint}.")
    return result


def gitlab_request(
    method: str, endpoint: str, data: dict | None = None
) -> dict | list | None:
    """Call the PIK GitLab REST API; return the decoded JSON, or None for a 404."""
    request = urllib.request.Request(
        f"https://{GITLAB_DOMAIN}/api/v4/{endpoint}",
        data=json.dumps(data).encode() if data is not None else None,
        method=method,
        headers={"PRIVATE-TOKEN": gitlab_token(), "Content-Type": "application/json"},
    )
    return send(request, "GitLab")


def gitlab_api(method: str, endpoint: str, data: dict | None = None) -> dict | None:
    """Call an endpoint that returns one object, or None for a 404."""
    result = gitlab_request(method, endpoint, data)
    if result is not None and not isinstance(result, dict):
        fail(f"GitLab returned an unexpected response for {endpoint}.")
    return result


def gitlab_list(endpoint: str) -> list[dict]:
    """Fetch a GitLab list endpoint, up to 100 entries."""
    result = gitlab_request("GET", f"{endpoint}?per_page=100")
    if not isinstance(result, list):
        fail(f"GitLab returned an unexpected response for {endpoint}.")
    return result


def encoded(path: str) -> str:
    """URL-encode a GitLab path for use as an id in API endpoints."""
    return urllib.parse.quote(path, safe="")


def lookup(repo: Repository) -> RepositoryState | None:
    """Return the state of a repository, or None if it does not exist."""
    if repo.host == "github":
        owner, name = repo.path.split("/", 1)
        found = github_graphql(FIND_GITHUB_REPO, {"owner": owner, "name": name})
        if found["repository"] is None:
            return None
        return RepositoryState(
            public=found["repository"]["visibility"] == "PUBLIC",
            empty=found["repository"]["isEmpty"],
        )
    project = gitlab_api("GET", f"projects/{encoded(repo.path)}")
    if project is None:
        return None
    return RepositoryState(
        public=project["visibility"] == "public", empty=project["empty_repo"]
    )


def create_public(repo: Repository, description: str) -> None:
    """Create an empty public repository."""
    namespace, name = repo.path.rsplit("/", 1)
    if repo.host == "github":
        owner = github_graphql(FIND_GITHUB_OWNER, {"login": namespace})
        if owner["repositoryOwner"] is None:
            fail(f"GitHub has no user or organisation '{namespace}'.")
        repository_input = {
            "name": name,
            "ownerId": owner["repositoryOwner"]["id"],
            "visibility": "PUBLIC",
            "description": description,
        }
        github_graphql(CREATE_GITHUB_REPO, {"input": repository_input})
        return
    group = gitlab_api("GET", f"namespaces/{encoded(namespace)}")
    if group is None:
        fail(f"PIK GitLab has no group or user '{namespace}' your token can see.")
    gitlab_api(
        "POST",
        "projects",
        {
            "name": name,
            "path": name,
            "namespace_id": group["id"],
            "visibility": "public",
            "description": description,
        },
    )


def mirror_description(primary: Repository) -> str:
    """Return the description given to the clone."""
    return f"Read-only mirror of {primary.web_url}"


def mark_clone(clone: Repository, primary: Repository) -> None:
    """Describe the clone as a mirror, add the topic, and switch off issues."""
    if clone.host == "github":
        owner, name = clone.path.split("/", 1)
        found = github_graphql(FIND_GITHUB_SETTINGS, {"owner": owner, "name": name})
        repository = found["repository"]
        topics = {
            node["topic"]["name"] for node in repository["repositoryTopics"]["nodes"]
        }
        settings = {
            "repositoryId": repository["id"],
            "description": mirror_description(primary),
            "homepageUrl": primary.web_url,
            "hasIssuesEnabled": False,
            "hasWikiEnabled": False,
            "hasProjectsEnabled": False,
        }
        github_graphql(UPDATE_GITHUB_REPO, {"input": settings})
        topic_input = {
            "repositoryId": repository["id"],
            "topicNames": sorted(topics | {MIRROR_TOPIC}),
        }
        github_graphql(UPDATE_GITHUB_TOPICS, {"input": topic_input})
        return
    project = gitlab_api("GET", f"projects/{encoded(clone.path)}")
    if project is None:
        fail(f"PIK GitLab has no project '{clone.path}' your token can see.")
    gitlab_api(
        "PUT",
        f"projects/{encoded(clone.path)}",
        {
            "description": mirror_description(primary),
            "topics": sorted({*project["topics"], MIRROR_TOPIC}),
            "issues_access_level": "disabled",
            "merge_requests_access_level": "disabled",
            "wiki_access_level": "disabled",
        },
    )


def foreign_commits(clone: Repository, primary: Repository) -> list[str]:
    """List commits on the clone that are in neither the primary nor this repository."""
    toplevel = git("rev-parse", "--show-toplevel").stdout.strip()
    with tempfile.TemporaryDirectory() as scratch:
        git("init", "--quiet", "--bare", scratch)
        sources = {
            "local": toplevel,
            "primary": f"{primary.web_url}.git",
            "clone": f"{clone.web_url}.git",
        }
        for namespace, source in sources.items():
            git(
                "-C",
                scratch,
                "fetch",
                "--quiet",
                "--no-tags",
                source,
                f"+refs/heads/*:refs/{namespace}/heads/*",
                f"+refs/tags/*:refs/{namespace}/tags/*",
                env=NO_PROMPT,
            )
        log = git(
            "-C",
            scratch,
            "log",
            "--oneline",
            "--glob=refs/clone/*",
            "--not",
            "--glob=refs/local/*",
            "--glob=refs/primary/*",
        )
        return log.stdout.splitlines()


def ensure_clone(clone: Repository, primary: Repository) -> None:
    """Create the clone if needed, check its history, and mark it as a mirror."""
    state = lookup(clone)
    if state is None:
        create_public(clone, mirror_description(primary))
        print(f"Created {clone.web_url}")
    elif not state.public:
        fail(
            f"{clone.web_url} exists but is not public. "
            "Make it public or delete it, then run this again."
        )
    elif state.empty:
        print(f"Mirror {clone.web_url} exists and is empty.")
    else:
        foreign = foreign_commits(clone, primary)
        if foreign:
            listing = "\n  ".join(foreign[:10])
            fail(
                f"{clone.web_url} has {len(foreign)} commits that are in neither "
                f"{primary.web_url} nor this repository, and mirroring would "
                f"delete them:\n  {listing}"
            )
        print(f"Mirror {clone.web_url} exists and holds only the primary's history.")
    mark_clone(clone, primary)
    print(f"Marked {clone.web_url} as a read-only mirror of {primary.web_url}.")


def generate_key_pair(comment: str) -> tuple[str, str]:
    """Generate an ed25519 key pair with ssh-keygen; return (private, public)."""
    if not shutil.which("ssh-keygen"):
        fail("ssh-keygen not found. Install the OpenSSH client and run this again.")
    with tempfile.TemporaryDirectory() as scratch:
        key = Path(scratch) / "mirror_key"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", key],
            capture_output=True,
            check=True,
        )
        return key.read_text(), key.with_suffix(".pub").read_text().strip()


def set_github_secret(repo: Repository, name: str, value: str) -> None:
    """Store an Actions secret, sealed with the repository's public key."""
    key = github_rest("GET", f"repos/{repo.path}/actions/secrets/public-key")
    if key is None:
        fail(f"Could not read the Actions secrets key of {repo.web_url}.")
    sealed = SealedBox(PublicKey(key["key"].encode(), Base64Encoder)).encrypt(
        value.encode(), Base64Encoder
    )
    github_rest(
        "PUT",
        f"repos/{repo.path}/actions/secrets/{name}",
        {"encrypted_value": sealed.decode(), "key_id": key["key_id"]},
    )


def deploy_key_title(primary: Repository) -> str:
    """Return the title of the deploy key the mirror is pushed with."""
    return f"Mirror push from {primary.web_url}"


def configure_github_to_gitlab(primary: Repository, clone: Repository) -> None:
    """Give the mirror workflow a fresh deploy key on the GitLab mirror."""
    private_key, public_key = generate_key_pair(deploy_key_title(primary))
    keys_endpoint = f"projects/{encoded(clone.path)}/deploy_keys"
    stale = [
        key["id"]
        for key in gitlab_list(keys_endpoint)
        if key["title"] == deploy_key_title(primary)
    ]
    gitlab_api(
        "POST",
        keys_endpoint,
        {"title": deploy_key_title(primary), "key": public_key, "can_push": True},
    )
    set_github_secret(primary, MIRROR_KEY_NAME, private_key)
    for key_id in stale:
        gitlab_request("DELETE", f"{keys_endpoint}/{key_id}")
    print(
        f"Added a deploy key to {clone.web_url} and stored its private key as "
        f"the {MIRROR_KEY_NAME} secret of {primary.web_url}."
    )


def find_push_mirror(primary: Repository, clone: Repository) -> dict | None:
    """Return the GitLab primary's push mirror to the clone, if there is one."""
    mirrors = gitlab_list(f"projects/{encoded(primary.path)}/remote_mirrors")
    address = f"@{GITHUB_SSH_HOST}/{clone.path}.git"
    return next((m for m in mirrors if m["url"].endswith(address)), None)


def configure_gitlab_to_github(primary: Repository, clone: Repository) -> None:
    """Set up GitLab's push mirror and its deploy key on the GitHub mirror."""
    meta = github_rest("GET", "meta")
    if meta is None:
        fail("Could not read GitHub's SSH host keys from its meta API.")
    settings = {
        "auth_method": "ssh_public_key",
        "enabled": True,
        "host_keys": meta["ssh_keys"],
        "keep_divergent_refs": False,
        "only_protected_branches": False,
    }
    mirrors_endpoint = f"projects/{encoded(primary.path)}/remote_mirrors"
    mirror = find_push_mirror(primary, clone)
    if mirror is None:
        url = f"ssh://git@{GITHUB_SSH_HOST}/{clone.path}.git"
        mirror = gitlab_api("POST", mirrors_endpoint, {"url": url, **settings})
    else:
        mirror = gitlab_api("PUT", f"{mirrors_endpoint}/{mirror['id']}", settings)
    if mirror is None:
        fail(f"Could not create or update the push mirror of {primary.web_url}.")
    found = gitlab_api("GET", f"{mirrors_endpoint}/{mirror['id']}/public_key")
    if found is None:
        fail(f"Could not read the push mirror's public key from {primary.web_url}.")
    public_key = found["public_key"].strip()

    keys_endpoint = f"repos/{clone.path}/keys"
    ours = [
        key
        for key in github_list(keys_endpoint)
        if key["title"] == deploy_key_title(primary)
    ]
    keep = next(
        (
            key
            for key in ours
            if key["key"].split()[:2] == public_key.split()[:2] and not key["read_only"]
        ),
        None,
    )
    for key in ours:
        if key is not keep:
            github_rest("DELETE", f"{keys_endpoint}/{key['id']}")
    if keep is None:
        github_rest(
            "POST",
            keys_endpoint,
            {"title": deploy_key_title(primary), "key": public_key, "read_only": False},
        )
    print(
        f"Set up the push mirror of {primary.web_url} with a deploy key on "
        f"{clone.web_url}."
    )


def mirror_ruleset(target: str) -> dict:
    """Return a ruleset that leaves all refs of one type to deploy keys."""
    return {
        "name": f"read-only mirror ({'branches' if target == 'BRANCH' else 'tags'})",
        "target": target,
        "enforcement": "ACTIVE",
        "conditions": {"refName": {"include": ["~ALL"], "exclude": []}},
        "bypassActors": [{"deployKey": True, "bypassMode": "ALWAYS"}],
        "rules": [
            {"type": "CREATION"},
            {
                "type": "UPDATE",
                "parameters": {"update": {"updateAllowsFetchAndMerge": False}},
            },
            {"type": "DELETION"},
        ],
    }


def protect_github_clone(clone: Repository) -> None:
    """Create or update the rulesets that make the GitHub mirror read-only."""
    owner, name = clone.path.split("/", 1)
    found = github_graphql(FIND_GITHUB_RULESETS, {"owner": owner, "name": name})
    repository = found["repository"]
    existing = {node["name"]: node["id"] for node in repository["rulesets"]["nodes"]}
    for target in ("BRANCH", "TAG"):
        ruleset = mirror_ruleset(target)
        if ruleset["name"] in existing:
            update = {"repositoryRulesetId": existing[ruleset["name"]], **ruleset}
            github_graphql(UPDATE_GITHUB_RULESET, {"input": update})
        else:
            create = {"sourceId": repository["id"], **ruleset}
            github_graphql(CREATE_GITHUB_RULESET, {"input": create})
    print(f"Only deploy keys can change branches and tags on {clone.web_url}.")


def protect_gitlab_clone(clone: Repository, primary: Repository) -> None:
    """Replace the GitLab mirror's protection rules with deploy-key-only rules."""
    project = f"projects/{encoded(clone.path)}"
    key = next(
        (
            key
            for key in gitlab_list(f"{project}/deploy_keys")
            if key["title"] == deploy_key_title(primary)
        ),
        None,
    )
    if key is None:
        fail(f"{clone.web_url} has no deploy key titled '{deploy_key_title(primary)}'.")
    for kind in ("protected_branches", "protected_tags"):
        for rule in gitlab_list(f"{project}/{kind}"):
            gitlab_request("DELETE", f"{project}/{kind}/{encoded(rule['name'])}")
    gitlab_api(
        "POST",
        f"{project}/protected_branches",
        {
            "name": "*",
            "push_access_level": 0,
            "merge_access_level": 0,
            "allow_force_push": True,
            "allowed_to_push": [{"deploy_key_id": key["id"]}],
        },
    )
    gitlab_api(
        "POST",
        f"{project}/protected_tags",
        {
            "name": "*",
            "create_access_level": 0,
            "allowed_to_create": [{"deploy_key_id": key["id"]}],
        },
    )
    print(
        f"Only the mirror's deploy key can push branches and tags to {clone.web_url}."
    )


def start_sync(primary: Repository, clone: Repository) -> None:
    """Sync the mirror once, through the workflow or GitLab's push mirror."""
    if primary.host == "gitlab":
        mirror = find_push_mirror(primary, clone)
        if mirror is None:
            fail(f"{primary.web_url} has no push mirror to {clone.web_url}.")
        endpoint = f"projects/{encoded(primary.path)}/remote_mirrors/{mirror['id']}"
        gitlab_request("POST", f"{endpoint}/sync")
        print(f"Started the push mirror of {primary.web_url}.")
        return
    repository = github_rest("GET", f"repos/{primary.path}")
    if repository is None:
        fail(f"GitHub has no repository {primary.path} your token can see.")
    dispatched = github_rest(
        "POST",
        f"repos/{primary.path}/actions/workflows/{MIRROR_WORKFLOW}/dispatches",
        {"ref": repository["default_branch"]},
    )
    if dispatched is None:
        print(
            f"{MIRROR_WORKFLOW} is not on {repository['default_branch']} yet, "
            "so the first sync runs with the next push."
        )
    else:
        print(f"Started {MIRROR_WORKFLOW} on {primary.web_url}.")


def confirm(question: str, *, assume_yes: bool) -> bool:
    """Ask a yes/no question; a closed input counts as no."""
    if assume_yes:
        return True
    try:
        return input(f"{question} [y/N] ").strip().lower() in {"y", "yes"}
    except EOFError:
        print()
        return False


def origin_url() -> str | None:
    """Return the address of the 'origin' remote, or None if there is none."""
    result = git("remote", "get-url", "origin", check=False)
    return result.stdout.strip() if result.returncode == 0 else None


def check_origin(primary: Repository) -> None:
    """Stop if 'origin' exists and points somewhere other than the primary."""
    url = origin_url()
    if url is not None and not primary.matches(url):
        fail(
            f"The 'origin' remote points at {url}, not at {primary.web_url}. "
            "Change the remote, or change the answer with "
            f"`copier update -d {primary.host}_repo=<owner/name>`."
        )


def ensure_primary(
    primary: Repository, description: str, *, create: bool, https: bool
) -> bool:
    """Check or create the primary and set 'origin'; return whether it needs a push."""
    check_origin(primary)
    state = lookup(primary)
    if state is None:
        if git("rev-parse", "--verify", "HEAD", check=False).returncode != 0:
            fail("The project has no commits yet. Commit first, then run this again.")
        question = (
            f"{primary.web_url} does not exist. Create it as a public repository?"
        )
        if not confirm(question, assume_yes=create):
            fail("Stopped without creating the primary repository.")
        create_public(primary, description)
        print(f"Created {primary.web_url}")
        state = RepositoryState(public=True, empty=True)
    elif not state.public:
        fail(
            f"{primary.web_url} is not public. "
            "Mirroring is limited to public repositories for now."
        )
    else:
        print(f"Primary {primary.web_url} exists and is public.")
    if origin_url() is None:
        git("remote", "add", "origin", primary.remote_url(https=https))
        print(f"Added remote 'origin' -> {primary.remote_url(https=https)}")
    return state.empty


def push_to_origin() -> None:
    """Push the current branch and all tags to 'origin'."""
    branch = git("symbolic-ref", "--quiet", "--short", "HEAD", check=False)
    if branch.returncode != 0:
        fail("HEAD is detached; check out a branch and run this again.")
    git("push", "--set-upstream", "origin", branch.stdout.strip())
    git("push", "origin", "--tags")
    print(f"Pushed {branch.stdout.strip()} and all tags to origin.")


def main() -> int:
    """Set up the primary and the mirror, then push to the primary if it is empty."""
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--create",
        action="store_true",
        help="create the primary repository without asking if it does not exist",
    )
    parser.add_argument(
        "--https",
        action="store_true",
        help="use an HTTPS address for a new 'origin' remote (default: SSH)",
    )
    args = parser.parse_args()

    config = json.loads((Path(__file__).parent / "mirror.json").read_text())
    clone_host = "gitlab" if config["primary_host"] == "github" else "github"
    primary = Repository(
        config["primary_host"], config[f"{config['primary_host']}_repo"]
    )
    clone = Repository(clone_host, config[f"{clone_host}_repo"])
    print(f"Primary: {primary.web_url}")
    print(f"Mirror:  {clone.web_url}")

    needs_push = ensure_primary(
        primary, config["description"], create=args.create, https=args.https
    )
    ensure_clone(clone, primary)
    if primary.host == "github":
        configure_github_to_gitlab(primary, clone)
    else:
        configure_gitlab_to_github(primary, clone)
    if clone.host == "github":
        protect_github_clone(clone)
    else:
        protect_gitlab_clone(clone, primary)
    if needs_push:
        push_to_origin()
    else:
        start_sync(primary, clone)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
