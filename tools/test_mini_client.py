"""Tests for mini_client.py.

The example registries prove its digests agree with the ones aireg wrote. The fixtures below are
built with the reader's own digest functions, so they prove only that it refuses what the file
spec tells a reader to refuse.

    python3 -m unittest discover -s tools -p test_mini_client.py
"""

import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

import mini_client

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def run(*arguments):
    """Run the reader. Returns its exit code and what it printed."""
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        code = mini_client.main([str(argument) for argument in arguments])
    return code, output.getvalue()


class Fixture:
    """A small registry on disk, every digest real."""

    def __init__(self, directory):
        self.root = Path(directory)
        self.rows = {}

    def publish(self, ref, status="active", yanked=False, depends_on=(), urls=("SKILL.md",)):
        namespace, kind, name, version = mini_client.parse_ref(ref)
        folder = self.root / "artifacts" / namespace / kind / name / version
        folder.mkdir(parents=True)
        data = ref.encode()
        (folder / "SKILL.md").write_bytes(data)
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        envelope = {
            "apiVersion": "aireg.sh/v1",
            "kind": kind,
            "metadata": {"name": name, "namespace": namespace, "version": version},
            "files": [{"path": "SKILL.md", "digest": digest, "size": len(data), "urls": list(urls)}],
            "spec": {"name": name},
            "relationships": [{"rel_type": "depends_on", "to": target} for target in depends_on],
        }
        row = {"version": version, "published_at": "2026-01-01T00:00:00Z"}
        row.update(status=status, yanked=yanked, digest=mini_client.content_digest(envelope))
        row["catalog_digest"] = mini_client.catalog_digest(envelope, row)
        (folder / "artifact.json").write_text(json.dumps(envelope), encoding="utf-8")
        self.rows.setdefault((namespace, kind, name), []).insert(0, row)
        return folder

    def write(self, latest=None):
        """Write the documents an indexer would. `latest` defaults to the last one published."""
        entries = []
        for (namespace, kind, name), rows in self.rows.items():
            named = {"namespace": namespace, "kind": kind, "name": name}
            named["latest"] = latest or rows[0]["version"]
            chosen = next(row for row in rows if row["version"] == named["latest"])
            entries.append({**named, "digest": chosen["digest"], "status": chosen["status"]})
            path = self.root / "artifacts" / namespace / kind / name / "versions.json"
            path.write_text(json.dumps({**named, "versions": rows}), encoding="utf-8")
        registry = {"format_version": 1, "name": "fixture", "capabilities": ["files"]}
        index = {"format_version": 1, "generated_at": "2026-01-01T00:00:00Z", "entries": entries}
        (self.root / "registry.json").write_text(json.dumps(registry), encoding="utf-8")
        (self.root / "index.json").write_text(json.dumps(index), encoding="utf-8")
        return self.root


class ExampleRegistries(unittest.TestCase):
    def test_reads_every_example_and_verifies_its_digests(self):
        for name, versions in (("acme-registry", 5), ("aireg", 15), ("fork-registry", 2)):
            with self.subTest(name):
                code, output = run(EXAMPLES / name)
                self.assertEqual(code, 0, output)
                self.assertIn(f"read {versions} versions", output)

    def test_resolves_latest_and_follows_depends_on(self):
        code, output = run(EXAMPLES / "acme-registry", "engineering/agent/reviewer")
        self.assertEqual(code, 0, output)
        self.assertIn("engineering/agent/reviewer -> 0.3.0", output)
        self.assertIn("ok engineering/skill/pr-review@1.2.0", output)
        self.assertIn("read 2 versions and 4 files", output)

    def test_reads_a_blob_through_blob_url(self):
        root = mini_client.Root(EXAMPLES / "acme-registry")
        envelope = root.fetch("engineering", "skill", "pr-review", "1.2.0")
        blobs = [item["path"] for item in envelope["files"] if "urls" not in item]
        self.assertEqual(blobs, ["assets/rubric.json"])
        self.assertEqual(root.files_read, 3)

    def test_checks_a_derived_from_edge_in_another_root(self):
        edge = "derived from engineering/skill/pr-review@1.2.0 in 'https://registry.acme.example'"
        _, alone = run(EXAMPLES / "fork-registry")
        self.assertIn(edge + ", a root this run was not given", alone)
        code, together = run(EXAMPLES / "fork-registry", "--peer", EXAMPLES / "acme-registry")
        self.assertEqual(code, 0, together)
        self.assertIn(edge + "\n", together)


class WhatAReaderRefuses(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.fixture = Fixture(folder.name)

    def refused(self, expected, *refs):
        code, output = run(self.fixture.root, *refs)
        self.assertEqual(code, 1, output)
        self.assertIn(expected, output)

    def test_a_file_whose_bytes_changed(self):
        folder = self.fixture.publish("team/skill/one@1.0.0")
        self.fixture.write()
        self.assertEqual(run(self.fixture.root)[0], 0)
        (folder / "SKILL.md").write_bytes(b"changed")
        self.refused("the file 'SKILL.md' does not match its size and digest")

    def test_a_file_longer_than_its_descriptor_says(self):
        folder = self.fixture.publish("team/skill/one@1.0.0")
        self.fixture.write()
        with open(folder / "SKILL.md", "ab") as handle:
            handle.write(b"\n")
        self.refused("the file 'SKILL.md' does not match its size and digest")

    def test_an_envelope_that_changed_after_it_was_listed(self):
        folder = self.fixture.publish("team/skill/one@1.0.0")
        self.fixture.write()
        envelope = json.loads((folder / "artifact.json").read_text(encoding="utf-8"))
        envelope["spec"]["description"] = "added later"
        (folder / "artifact.json").write_text(json.dumps(envelope), encoding="utf-8")
        self.refused("the content digest is")

    def test_a_status_change_that_left_the_catalog_digest_behind(self):
        self.fixture.publish("team/skill/one@1.0.0")
        self.fixture.rows[("team", "skill", "one")][0]["status"] = "deprecated"
        self.fixture.write()
        self.refused("the catalog digest is")

    def test_an_envelope_number_not_written_as_an_integer(self):
        folder = self.fixture.publish("team/skill/one@1.0.0")
        self.fixture.write()
        text = (folder / "artifact.json").read_text(encoding="utf-8")
        text = text.replace('"spec": {', '"spec": {"weight": 1.0, ')
        (folder / "artifact.json").write_text(text, encoding="utf-8")
        self.refused("the number 1.0 is not written as an integer")

    def test_a_document_that_repeats_a_member_name(self):
        self.fixture.publish("team/skill/one@1.0.0")
        registry = self.fixture.write() / "registry.json"
        registry.write_text('{"format_version": 1, "format_version": 1}', encoding="utf-8")
        self.refused("a member name is repeated")

    def test_latest_that_is_not_the_newest_active_version(self):
        self.fixture.publish("team/skill/one@1.0.0")
        self.fixture.publish("team/skill/one@1.1.0")
        self.fixture.write(latest="1.0.0")
        self.refused("latest is '1.0.0', where section 3.3 requires 1.1.0")

    def test_a_draft_resolves_only_when_pinned(self):
        self.fixture.publish("team/skill/one@1.0.0", status="draft")
        self.fixture.write()
        code, output = run(self.fixture.root)
        self.assertEqual(code, 0, output)
        self.assertIn("team/skill/one: not resolved: team/skill/one@1.0.0 is draft", output)
        self.refused("which an unpinned request does not resolve", "team/skill/one")
        self.assertEqual(run(self.fixture.root, "team/skill/one@1.0.0")[0], 0)

    def test_a_blocked_or_yanked_version_even_when_pinned(self):
        self.fixture.publish("team/skill/one@1.0.0", status="blocked")
        self.fixture.publish("team/skill/two@1.0.0", yanked=True)
        self.fixture.write()
        self.refused("team/skill/one@1.0.0 is blocked", "team/skill/one@1.0.0")
        self.refused("team/skill/two@1.0.0 is yanked, and this reader", "team/skill/two@1.0.0")

    def test_a_version_whose_dependency_is_withheld(self):
        self.fixture.publish("team/skill/one@1.0.0", status="blocked")
        self.fixture.publish("team/agent/two@1.0.0", depends_on=["team/skill/one@1.0.0"])
        self.fixture.write()
        self.refused("not resolved: team/skill/one@1.0.0 is blocked", "team/agent/two")

    def test_a_reference_that_leaves_the_version_directory(self):
        self.fixture.publish("team/skill/one@1.0.0", urls=["../../../../../registry.json"])
        self.fixture.write()
        self.refused("does not stay inside")

    def test_a_link_that_leaves_the_version_directory(self):
        folder = self.fixture.publish("team/skill/one@1.0.0")
        root = self.fixture.write()
        (root / "outside.md").write_bytes((folder / "SKILL.md").read_bytes())
        (folder / "SKILL.md").unlink()
        try:
            os.symlink(root / "outside.md", folder / "SKILL.md")
        except (OSError, NotImplementedError):
            self.skipTest("this platform does not let the test create a symbolic link")
        self.refused("leaves through a link")

    def test_file_paths_that_section_2_3_rules_out(self):
        mini_client.check_file_paths(["SKILL.md", "references/checklist.md"], "fixture")
        for paths in (
            ["../x"], ["a//b"], ["/a"], ["a\\b"], ["c:x"], ["a\u0007"], [".git/config"],
            ["x/.GIT. /y"], ["x/git~1/y"], [".g\u200cit/y"], ["a", "A"], ["a", "a/b"],
        ):
            with self.subTest(paths), self.assertRaises(mini_client.Refused):
                mini_client.check_file_paths(paths, "fixture")


class WhatAReaderResolves(unittest.TestCase):
    def test_a_dependency_cycle_ends_where_it_began(self):
        with tempfile.TemporaryDirectory() as folder:
            fixture = Fixture(folder)
            fixture.publish("team/skill/one@1.0.0", depends_on=["team/skill/two@1.0.0"])
            fixture.publish("team/skill/two@1.0.0", depends_on=["team/skill/one@1.0.0"])
            code, output = run(fixture.write(), "team/skill/one")
        self.assertEqual(code, 0, output)
        self.assertIn("read 2 versions and 2 files", output)

    def test_latest_ranks_releases_over_prereleases_and_semver_over_the_rest(self):
        def newest(*versions, **withheld):
            rows = [{"version": item, "status": "active", "yanked": False} for item in versions]
            rows += [{"version": item, **state} for item, state in withheld.items()]
            return mini_client.newest(rows)

        self.assertEqual(newest("1.2.0", "1.10.0", "1.9.0"), {"1.10.0"})
        self.assertEqual(newest("1.0.0-rc.1", "1.0.0", "1.0.0-rc.2"), {"1.0.0"})
        self.assertEqual(newest("1.0.0", "2.0.0-rc.1"), {"1.0.0"})
        self.assertEqual(newest("1.0.0-rc.1", "1.0.0-rc.beta", "1.0.0-rc"), {"1.0.0-rc.beta"})
        self.assertEqual(newest("nightly", "0.0.1", "v9.0.0"), {"0.0.1"})
        self.assertEqual(newest("nightly", "v9.0.0"), {"nightly"})
        self.assertEqual(newest("1.0.0+linux", "1.0.0+macos"), {"1.0.0+linux", "1.0.0+macos"})
        self.assertEqual(newest("1.0.0", gone={"status": "active", "yanked": True}), {"1.0.0"})
        self.assertEqual(newest(old={"status": "archived", "yanked": False}), set())

    def test_canonical_form_follows_rfc_8785(self):
        # The sorting example of RFC 8785, section 3.2.3: by UTF-16 code unit, not code point.
        names = ["\u20ac", "\r", "\ufb33", "1", "\U0001f600", "\u0080", "\u00f6"]
        text = mini_client.canonical({name: 0 for name in names})
        expected = ["\r", "1", "\u0080", "\u00f6", "\u20ac", "\U0001f600", "\ufb33"]
        self.assertEqual(list(json.loads(text)), expected)
        value = {"b": [1, True, None, "\u20ac\n\"\\/\u0000\u001f\u007f"], "a": -0}
        canonical = '{"a":0,"b":[1,true,null,"\u20ac\\n\\"\\\\/\\u0000\\u001f\u007f"]}'
        self.assertEqual(mini_client.canonical(value), canonical)


if __name__ == "__main__":
    unittest.main()
