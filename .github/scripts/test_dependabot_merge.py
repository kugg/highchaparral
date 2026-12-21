import unittest
from unittest.mock import patch

import dependabot_merge as gate


def check(name, conclusion="success", **overrides):
    return {"name": name, "head_sha": "tip", "app": {"id": 15368},
            "status": "completed", "conclusion": conclusion, **overrides}


class BuildGate(unittest.TestCase):
    def setUp(self):
        repo = {"full_name": "kugg/highchaparral"}
        self.pr = {
            "state": "open", "draft": False, "user": {"login": "dependabot[bot]"},
            "base": {"ref": "main", "repo": repo, "sha": "base"},
            "head": {"ref": "dependabot/npm/update", "repo": repo, "sha": "tip"},
            "commits": 1, "mergeable": True, "mergeable_state": "unstable",
        }
        self.commit = {
            "author": {"login": "dependabot[bot]"}, "committer": {"login": "web-flow"},
            "commit": {"verification": {"verified": True}}, "parents": [{"sha": "base"}],
        }
        self.runs = [check("full-go-suite"), check("browser-source")]
        self.comments = []
        self.writes = []
        mock = patch.object(gate, "api", self.api)
        mock.start()
        self.addCleanup(mock.stop)

    def api(self, path, *args):
        if "--method" in args:
            self.writes.append((path, *args))
            return {"merged": True, "sha": "merged"}
        if path == "pulls/124":
            return self.pr
        if path == "commits/tip":
            return self.commit
        if path.startswith("commits/tip/check-runs?"):
            return {"check_runs": self.runs, "total_count": len(self.runs)}
        if path.startswith("issues/124/comments?"):
            return [[], self.comments]
        self.fail(path)

    def test_only_merge_the_tested_head_even_when_audit_is_red(self):
        self.runs.append(check("Go (govulncheck)", "failure"))
        gate.evaluate(124, "tip")
        self.assertEqual(self.writes, [("pulls/124/merge", "--method", "PUT", "-f", "sha=tip")])

    def test_rebase_once_then_require_green_builds(self):
        self.runs[1] = check("browser-source", "failure")
        gate.evaluate(124, "tip")
        self.assertEqual(len(self.writes), 1)
        self.assertEqual(self.writes[0][:3], ("issues/124/comments", "--method", "POST"))
        body = self.writes.pop()[-1].removeprefix("body=")
        self.assertEqual(body.splitlines()[0], "@dependabot rebase")
        self.comments.append({"user": {"login": "github-actions[bot]"}, "body": body})
        gate.evaluate(124, "tip")
        self.assertEqual(self.writes, [])
        self.runs[1] = check("browser-source")
        gate.evaluate(124, "tip")
        self.assertEqual(self.writes[0][0], "pulls/124/merge")

    def test_behind_main_requires_rebase_even_with_old_successes(self):
        self.pr["base"]["sha"] = "new-main"
        gate.evaluate(124, "")  # manual recheck
        self.assertEqual([w[0] for w in self.writes], ["issues/124/comments"])

    def test_head_changes_while_checking_builds(self):
        def change_head(sha):
            self.pr["head"]["sha"] = "replacement"
            return "pass"

        with patch.object(gate, "builds", change_head):
            gate.evaluate(124, "tip")
        self.assertEqual(self.writes, [])

    def test_missing_ambiguous_or_untrusted_result_cannot_merge(self):
        for extra in ([], [check("browser-source")] * 2, [check("browser-source", "skipped")],
                      [check("browser-source", "cancelled")], [check("browser-source", status="queued")],
                      [check("browser-source", head_sha="old")], [check("browser-source", app={"id": 1})]):
            with self.subTest(extra=extra):
                self.runs = [check("full-go-suite"), *extra]
                gate.evaluate(124, "tip")
                self.assertEqual(self.writes, [])

    def test_stale_event_or_ineligible_pr_cannot_write(self):
        gate.evaluate(124, "old")
        for obj, change in ((self.pr, {"draft": True}), (self.pr, {"state": "closed"}),
                            (self.pr, {"commits": 2}), (self.pr["user"], {"login": "someone"}),
                            (self.pr["head"], {"repo": {"full_name": "fork/repo"}}),
                            (self.pr["base"], {"ref": "other"}), (self.pr, {"mergeable_state": "blocked"}),
                            (self.commit["author"], {"login": "someone"}),
                            (self.commit["commit"]["verification"], {"verified": False})):
            with self.subTest(change=change), patch.dict(obj, change):
                gate.evaluate(124, "tip")
                self.assertEqual(self.writes, [])
