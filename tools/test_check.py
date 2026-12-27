#!/usr/bin/env python3
"""Exercise check.py on copies of the example registries."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent
CHECK = ROOT / "tools" / "check.py"
SKILL = Path("artifacts", "engineering", "skill", "pr-review")


class CheckFixTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.temp = Path(temporary.name).resolve()
        self.registry = self.temp / "registry"
        shutil.copytree(ROOT / "examples" / "acme-registry", self.registry)
        self.outside = self.temp / "outside"
        self.outside.mkdir()

    def check(self, *args):
        return subprocess.run(
            [sys.executable, "-I", str(CHECK), str(self.registry), *args],
            text=True, capture_output=True,
        )

    def link(self, relative):
        """Move a registry file or folder outside and leave a symlink in its place."""
        source = self.registry / relative
        target = self.outside / source.name
        shutil.move(str(source), str(target))
        try:
            source.symlink_to(target, target_is_directory=target.is_dir())
        except OSError as error:
            self.skipTest(f"cannot create symlinks here: {error}")
        return target

    def snapshot(self):
        return {
            path.relative_to(self.outside): path.read_bytes()
            for path in sorted(self.outside.rglob("*")) if path.is_file()
        }

    def stale(self, path):
        """Compact a JSON file and break its first file digest, if it has one,
        so --fix rewrites it."""
        document = json.loads(path.read_text(encoding="utf-8"))
        if "files" in document:
            document["files"][0]["digest"] = "sha256:" + "0" * 64
        path.write_text(json.dumps(document), encoding="utf-8")

    def assert_refused(self, *stale):
        for path in stale:
            self.stale(path)
        before = self.snapshot()
        result = self.check("--fix")
        self.assertEqual(self.snapshot(), before, "a file outside the registry was rewritten")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("symlink", result.stdout)

    def test_fix_restores_a_stale_artifact_to_the_example(self):
        example = ROOT / "examples" / "acme-registry"
        self.stale(self.registry / SKILL / "1.2.0" / "artifact.json")
        result = self.check("--fix")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for path in sorted(example.rglob("*")):
            if path.is_file():
                copy = self.registry / path.relative_to(example)
                self.assertEqual(copy.read_bytes(), path.read_bytes(), path)

    def test_linked_namespace_is_not_read_or_rewritten(self):
        namespace = self.link(Path("artifacts", "engineering"))
        self.assert_refused(
            namespace / "skill" / "pr-review" / "versions.json",
            namespace / "skill" / "pr-review" / "1.2.0" / "artifact.json",
        )


FORK = Path("artifacts", "platform", "skill", "pr-review", "1.0.0", "artifact.json")
COPY = Path("artifacts", "platform", "skill", "pr-review-security", "1.0.0", "artifact.json")


class DerivedFromTests(unittest.TestCase):
    """derived_from edges in examples/fork-registry, file spec section 3.4.1."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.registry = Path(temporary.name).resolve() / "registry"
        shutil.copytree(ROOT / "examples" / "fork-registry", self.registry)

    def check(self, *args):
        return subprocess.run(
            [sys.executable, "-I", str(CHECK), str(self.registry), *args],
            text=True, capture_output=True,
        )

    def edit_edge(self, path, **changes):
        """Change the first relationship of an envelope; None removes a field."""
        envelope_path = self.registry / path
        envelope = json.loads(envelope_path.read_text(encoding="utf-8"))
        edge = envelope["relationships"][0]
        for key, value in changes.items():
            if value is None:
                edge.pop(key, None)
            else:
                edge[key] = value
        envelope_path.write_text(json.dumps(envelope), encoding="utf-8")

    def test_fork_registry_passes_without_warnings(self):
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("(0 warning(s))", result.stdout)

    def test_same_registry_digest_must_match_the_source(self):
        self.edit_edge(COPY, digest="sha256:" + "0" * 64)
        result = self.check("--fix")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("derived_from platform/skill/pr-review@1.0.0 digest", result.stdout)

    def test_cross_registry_edge_needs_a_digest(self):
        self.edit_edge(FORK, digest=None)
        result = self.check("--fix")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("names a registry_url, so it needs a sha256 digest", result.stdout)

    def test_source_is_of_the_same_kind(self):
        self.edit_edge(FORK, to="engineering/agent/reviewer@0.3.0")
        result = self.check("--fix")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("derived_from engineering/agent/reviewer@0.3.0 is not a skill", result.stdout)


class JsonOutputTests(unittest.TestCase):
    """--json prints the findings of the default output, each with its file and spec section."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.registry = Path(temporary.name).resolve() / "registry"
        shutil.copytree(ROOT / "examples" / "acme-registry", self.registry)

    def check(self, *args):
        return subprocess.run(
            [sys.executable, "-I", str(CHECK), str(self.registry), *args],
            text=True, capture_output=True,
        )

    def report(self, *args):
        result = self.check("--json", *args)
        self.assertEqual(result.stderr, "")
        return result.returncode, json.loads(result.stdout)

    def test_a_passing_registry_has_no_findings(self):
        code, report = self.report()
        self.assertEqual(code, 0)
        self.assertEqual(report, {"report_version": 1, "root": self.registry.as_posix(), "findings": []})

    def test_a_finding_names_its_file_and_spec_section(self):
        with (self.registry / SKILL / "1.2.0" / "SKILL.md").open("ab") as native:
            native.write(b"changed")
        (self.registry / SKILL / "9.9.9").mkdir()
        code, report = self.report()
        self.assertEqual(code, 1)
        envelope = (SKILL / "1.2.0" / "artifact.json").as_posix()
        self.assertEqual(
            [(found["severity"], found["rule"], found["file"]) for found in report["findings"]],
            [
                ("error", "4.1", envelope),  # the digest of SKILL.md
                ("error", "4.1", envelope),  # its size
                ("error", "3.3", (SKILL / "versions.json").as_posix()),  # a folder no row lists
            ],
        )
        self.assertIn("SKILL.md digest mismatch", report["findings"][0]["message"])

    def test_json_carries_the_messages_the_default_output_prints(self):
        shutil.rmtree(self.registry / SKILL / "1.1.0")  # a warning under --partial
        (self.registry / SKILL / "9.9.9").mkdir()  # an error
        plain = self.check("--partial")
        code, report = self.report("--partial")
        self.assertEqual(code, plain.returncode)
        # The default output prints every warning, then every error.
        printed = [f"{found['severity']}: {found['message']}" for found in report["findings"]]
        printed.sort(key=lambda line: line.startswith("error: "))
        self.assertEqual(printed, plain.stdout.splitlines()[:-1])
        self.assertEqual({found["severity"] for found in report["findings"]}, {"warning", "error"})

    def test_print_digests_does_not_combine_with_json(self):
        result = self.check("--json", "--print-digests")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("--json", result.stderr)


if __name__ == "__main__":
    unittest.main()
