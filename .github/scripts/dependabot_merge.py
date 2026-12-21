"""Merge a verified Dependabot head, or request a single rebase and wait for CI."""

import json
import os
import subprocess


REPO = "kugg/highchaparral"
BOT = "dependabot[bot]"
# Match main's protected contexts, including their GitHub Actions app ID.
BUILDS = {"full-go-suite", "browser-source"}
ACTIONS_APP = 15368


def api(path, *args):
    return json.loads(subprocess.check_output(["gh", "api", f"repos/{REPO}/{path}", *args]))


def eligible(pr):
    return (
        pr["state"] == "open"
        and not pr["draft"]
        and pr["user"]["login"] == BOT
        and pr["base"]["ref"] == "main"
        and pr["base"]["repo"]["full_name"] == REPO
        and (pr["head"]["repo"] or {}).get("full_name") == REPO
        and pr["head"]["ref"].startswith("dependabot/")
        and pr["commits"] == 1
    )


def builds(sha):
    data = api(f"commits/{sha}/check-runs?app_id={ACTIONS_APP}&filter=latest&per_page=100")
    runs = [
        r for r in data["check_runs"]
        if r["name"] in BUILDS and r["app"]["id"] == ACTIONS_APP and r["head_sha"] == sha
    ]
    if (
        data["total_count"] != len(data["check_runs"])
        or len(runs) != len(BUILDS)
        or {r["name"] for r in runs} != BUILDS
        or any(r["status"] != "completed" for r in runs)
    ):
        return "wait"
    results = {r["conclusion"] for r in runs}
    if results == {"success"}:
        return "pass"
    if results & {"failure", "timed_out"}:
        return "fail"
    return "wait"


def request_rebase(number, base):
    # A rebase changes the head, so key the retry limit to main instead.
    path = f"issues/{number}/comments"
    marker = f"<!-- dependabot-build-gate:{base} -->"
    pages = api(f"{path}?per_page=100", "--paginate", "--slurp")
    if any(
        c["user"]["login"] == "github-actions[bot]" and marker in c["body"]
        for page in pages for c in page
    ):
        return "Already requested a rebase on this base; leaving open for review."
    api(path, "--method", "POST", "-f", f"body=@dependabot rebase\n\n{marker}")
    return "Requested a rebase; waiting for new builds."


def evaluate(number, run_head):
    path = f"pulls/{number}"
    pr = api(path)
    sha = pr["head"]["sha"]
    if not eligible(pr) or (run_head and run_head != sha):
        return "Ineligible PR or stale workflow run."

    # PR authorship alone doesn't prevent someone replacing the branch tip.
    commit = api(f"commits/{sha}")
    if not (
        (commit["author"] or {}).get("login") == BOT
        and (commit["committer"] or {}).get("login") == "web-flow"
        and commit["commit"]["verification"]["verified"]
        and len(commit["parents"]) == 1
    ):
        return "Expected one GitHub-signed Dependabot commit; leaving open for review."

    result = builds(sha)
    if result == "wait":
        return "Waiting for both required build results."
    pr = api(path)
    if not eligible(pr) or pr["head"]["sha"] != sha:
        return "PR changed during evaluation."
    base = pr["base"]["sha"]
    if result == "fail" or commit["parents"][0]["sha"] != base:
        return request_rebase(number, base)
    if not pr["mergeable"] or pr["mergeable_state"] not in {"clean", "unstable"}:
        return "GitHub has not marked the PR mergeable."

    # The server enforces the head SHA and strict branch protection atomically.
    merge = api(f"{path}/merge", "--method", "PUT", "-f", f"sha={sha}")
    if not merge["merged"]:
        raise RuntimeError("GitHub declined the merge")
    return f"Merged {sha} as {merge['sha']}."


if __name__ == "__main__":
    number = int(os.environ["PR_NUMBER"])
    head = os.environ["RUN_HEAD"]
    if not head and os.environ["GITHUB_EVENT_NAME"] != "workflow_dispatch":
        raise ValueError("Missing triggering workflow head")
    print(f"#{number}: {evaluate(number, head)}")
