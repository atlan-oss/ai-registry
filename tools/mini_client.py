#!/usr/bin/env python3
"""Read a registry the way a client does, as a second implementation of the file spec.

Written from spec/file-spec.md and spec/schemas/ alone, without reading tools/check.py or cli/,
to show that the format can be implemented from its text. Standard library only.

    python3 tools/mini_client.py examples/acme-registry
    python3 tools/mini_client.py examples/acme-registry engineering/agent/reviewer
    python3 tools/mini_client.py examples/fork-registry --peer examples/acme-registry

With no ref, it resolves every index.json entry as a bare ref (section 2.2), follows each
depends_on edge (section 6), then reads every other version the versions documents list, as a
client holding a lockfile would. It checks each envelope against its content digest (section
4.2) and catalog digest (section 4.3), and each file against its size and digest (section 4.1).

It reads directory roots only, never uses the network, installs nothing and keeps no lockfile.
Where the spec leaves a choice to the reader, a comment that starts "Reading:" says which one
this client made.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import unicodedata
from urllib.parse import unquote, urlsplit

FORMAT_VERSION = 1
API_VERSION = "aireg.sh/v1"
DEFAULT_BLOB_URL = "blobs/sha256/{digest}"
# Reading: section 11 says to cap the size of a JSON document, and gives no number.
MAX_DOCUMENT_BYTES = 64 * 1024 * 1024
MAX_INTEGER = 2**53 - 1  # section 4.2
STATUSES = ("draft", "pending_review", "active", "blocked", "deprecated", "archived")
TYPES = {str: "a string", int: "an integer", bool: "a boolean", list: "an array", dict: "an object"}

# Section 2.1.
NAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?")
KIND = re.compile(r"[a-z][a-z0-9_]{0,31}")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}")
DEVICE = re.compile(r"(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?", re.IGNORECASE)
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
# SemVer 2.0.0, from the grammar at semver.org.
SEMVER = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
# Section 2.3.
CONTROL = re.compile(r"[\u0000-\u001f\u007f-\u009f]")
HFS_IGNORED = re.compile(r"[\u200c-\u200f\u202a-\u202e\u206a-\u206f\ufeff]")


class Refused(Exception):
    """A root, a document or a file breaks the spec, or names what this reader cannot read."""


class Withheld(Refused):
    """A version's status or yank keeps it from this request (section 3.3). The root is fine."""


def field(document, name, kind, where):
    """A required member of the right JSON type."""
    value = document.get(name)
    if not isinstance(value, kind) or (isinstance(value, bool) and kind is not bool):
        raise Refused(f"{where}: {name} is missing or is not {TYPES[kind]}")
    return value


def load_json(path, where, envelope=False):
    """Parse one document. An envelope is held to section 4.2: no number but an integer."""

    def members(pairs):
        # Reading: the spec is silent on a repeated member name. RFC 8785 takes I-JSON input,
        # which forbids one, so a document that repeats a name is refused, not guessed at.
        names = [name for name, _ in pairs]
        if len(set(names)) != len(names):
            raise Refused("a member name is repeated")
        return dict(pairs)

    def not_an_integer(text):
        # Reading: section 4.2 rules out "non-integer numbers" without saying whether 1.0 or
        # 1e2 is one. A JavaScript reader cannot tell 1.0 from 1, so this one goes by spelling.
        raise Refused(f"the number {text} is not written as an integer (section 4.2)")

    hooks = {"parse_float": not_an_integer, "parse_constant": not_an_integer} if envelope else {}
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_DOCUMENT_BYTES + 1)
        if len(raw) > MAX_DOCUMENT_BYTES:
            raise Refused(f"larger than {MAX_DOCUMENT_BYTES} bytes")
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=members, **hooks)
    except FileNotFoundError:
        raise Refused(f"{where}: not found") from None
    except (OSError, ValueError, RecursionError, Refused) as error:
        raise Refused(f"{where}: {error}") from None
    if not isinstance(document, dict):
        raise Refused(f"{where}: not a JSON object")
    return document


def canonical(value):
    """RFC 8785 for what section 4.2 allows: the only numbers are integers within 2^53 - 1."""
    if value is None or isinstance(value, (bool, str)):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, int):
        if abs(value) > MAX_INTEGER:
            raise Refused(f"the integer {value} is outside 2^53 - 1 (section 4.2)")
        return str(value)
    if isinstance(value, list):
        return "[" + ",".join(canonical(item) for item in value) + "]"
    if isinstance(value, dict):
        # RFC 8785 sorts member names by UTF-16 code unit, which is their UTF-16BE byte order.
        members = sorted(value.items(), key=lambda member: member[0].encode("utf-16-be"))
        pairs = (f"{canonical(name)}:{canonical(item)}" for name, item in members)
        return "{" + ",".join(pairs) + "}"
    raise Refused(f"the number {value} is not an integer (section 4.2)")


def digest_of(value):
    try:
        return "sha256:" + hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()
    except UnicodeEncodeError:
        raise Refused("a string holds half of a surrogate pair, which RFC 8785 refuses") from None


def content_digest(envelope):
    """Section 4.2: the envelope as received, less metadata.digest and metadata.status."""
    metadata = dict(envelope["metadata"])
    metadata.pop("digest", None)
    metadata.pop("status", None)
    return digest_of({**envelope, "metadata": metadata})


def catalog_digest(envelope, row):
    """Section 4.3: the content digest plus the version's catalog state."""
    return digest_of({
        "digest": row["digest"],
        "status": row["status"],
        "yanked": row["yanked"],
        "labels": envelope["metadata"].get("labels", {}),
        "annotations": envelope["metadata"].get("annotations", {}),
        "relationships": envelope.get("relationships", []),
    })


def file_digest(path, size):
    """Section 4.1, reading no further than section 11 allows: one byte past `size`.
    Returns how many bytes it read and their digest."""
    hasher, count = hashlib.sha256(), 0
    with open(path, "rb") as handle:
        while count <= size:
            chunk = handle.read(min(1 << 20, size + 1 - count))
            if not chunk:
                break
            hasher.update(chunk)
            count += len(chunk)
    return count, "sha256:" + hasher.hexdigest()


def precedence(version):
    """A sort key for section 3.3, or None for a version that does not parse as semver."""
    match = SEMVER.fullmatch(version)
    if not match:
        return None
    core = tuple(int(number) for number in match.group(1, 2, 3))
    if match.group(4) is None:
        return (1, core, ())
    # SemVer ranks a numeric identifier below an alphanumeric one, and a list above its prefix.
    identifiers = tuple(
        (0, int(part), "") if part.isdigit() else (1, 0, part) for part in match.group(4).split(".")
    )
    # Reading: "with a release ahead of every prerelease" is taken at its word, so 1.0.0 is
    # newer than 2.0.0-rc.1. Plain semver precedence would rank them the other way.
    return (0, core, identifiers)


def newest(rows):
    """Section 3.3: the versions `latest` may name. Empty when none is active and unyanked."""
    live = [row["version"] for row in rows if row["status"] == "active" and not row["yanked"]]
    ranked = {version: precedence(version) for version in live}
    parsed = [key for key in ranked.values() if key is not None]
    if not parsed:
        return set(live[:1])
    # Reading: versions that differ only in build metadata have equal precedence, and the spec
    # does not say which is newer, so `latest` may name any of them.
    return {version for version, key in ranked.items() if key == max(parsed)}


def check_segments(namespace, kind, name, version=None):
    """Section 2.1: each segment's grammar, checked before any of them becomes a path."""
    segments = [("namespace", NAME, namespace), ("kind", KIND, kind), ("name", NAME, name)]
    if version is not None:
        segments.append(("version", VERSION, version))
    for label, grammar, value in segments:
        if not isinstance(value, str) or not grammar.fullmatch(value) or DEVICE.fullmatch(value):
            raise Refused(f"the {label} {value!a} is outside the section 2.1 grammar")
    if version == "latest":
        raise Refused("latest is reserved and is not a version (section 2.1)")


def parse_ref(ref):
    """Section 2.2: <namespace>/<kind>/<name>, with or without @<version>."""
    path, at, version = ref.partition("@") if isinstance(ref, str) else ("", "", "")
    parts = path.split("/")
    if len(parts) != 3 or (at and not version):
        raise Refused(f"{ref!a} is not a ref (section 2.2)")
    check_segments(*parts, version or None)
    return (*parts, version or None)


def show(key):
    return "{}/{}/{}@{}".format(*key)


def check_file_paths(paths, where):
    """Section 2.3: every platform stores each path inside the version directory, as one file."""
    for path in paths:
        segments = path.split("/")
        stored = [HFS_IGNORED.sub("", segment).lower().rstrip(". ") for segment in segments]
        if (
            any(segment in ("", ".", "..") for segment in segments)
            or any(segment in (".git", "git~1") for segment in stored)
            or "\\" in path
            or ":" in path
            or CONTROL.search(path)
        ):
            raise Refused(f"{where}: the file path {path!a} breaks section 2.3")
    folded = [unicodedata.normalize("NFC", path).lower() for path in paths]
    taken = set(folded)
    if len(taken) != len(folded):
        raise Refused(f"{where}: two file paths are one file where case is ignored (section 2.3)")
    for path, key in zip(paths, folded):
        parts = key.split("/")
        if any("/".join(parts[:depth]) in taken for depth in range(1, len(parts))):
            raise Refused(f"{where}: the file path {path!a} sits under another file (section 2.3)")


def locate(base, reference, where):
    """Section 11: a relative reference resolved against a directory. It stays inside, and no
    symbolic link leads out. Returns None for a URL, which this offline reader does not fetch."""
    try:
        parts = urlsplit(reference)
    except (AttributeError, TypeError, ValueError):
        raise Refused(f"{where}: {reference!a} is not a URI reference") from None
    if parts.scheme or parts.netloc:
        return None
    # Reading: the schema calls the entry a URI reference, so %20 is a space here and a
    # query or fragment is dropped. A reader that takes it as a plain path differs.
    path = unquote(parts.path)
    outside = path.startswith("/") or "\\" in path or ".." in path.split("/")
    if not path or outside or CONTROL.search(path):
        raise Refused(f"{where}: the reference {reference!a} does not stay inside (section 11)")
    base = os.path.realpath(base)
    target = os.path.realpath(os.path.join(base, *path.split("/")))
    try:
        inside = os.path.commonpath([base, target]) == base
    except ValueError:
        inside = False
    if not inside:
        raise Refused(f"{where}: the reference {reference!a} leaves through a link (section 11)")
    return target


def state(row):
    """A version's status, yank and reason in a few words. Empty for a plain active version."""
    words = [] if row["status"] == "active" else [row["status"]]
    words += ["yanked"] if row["yanked"] else []
    return ", ".join(words) + (f" ({row['reason']!a})" if words and row.get("reason") else "")


def admit(key, row, pinned, named):
    """Section 3.3: may a client that holds no lockfile install this version for this request?"""
    if row["yanked"]:
        raise Withheld(f"{show(key)} is {state(row)}, and this reader holds no lockfile")
    if row["status"] == "blocked":
        raise Withheld(f"{show(key)} is {state(row)}")
    if row["status"] in ("draft", "pending_review") and not pinned:
        raise Withheld(f"{show(key)} is {state(row)}, which an unpinned request does not resolve")
    # Reading: "unless the request names the artifact" is taken to mean a ref the user gave. A
    # depends_on edge names its target too, but the user did not ask for it.
    if row["status"] == "archived" and not named:
        return state(row) + ", and the request does not name it"
    return state(row)


class Root:
    """One directory root (section 1), read through its documents and never by listing folders."""

    def __init__(self, directory):
        self.directory = os.path.realpath(directory)
        registry = self.document("registry.json")
        if registry.get("kind", "registry") != "registry":
            raise Refused("registry.json: its kind is not registry (section 3.1)")
        # The format_version schema says a reader refuses a value it does not understand.
        if field(registry, "format_version", int, "registry.json") != FORMAT_VERSION:
            raise Refused(f"registry.json: format_version is not {FORMAT_VERSION}")
        # Reading: rule 5 says a client uses only what registry.json claims, so a root that does
        # not advertise "files" is refused. Section 3.1 does not say so outright.
        if "files" not in field(registry, "capabilities", list, "registry.json"):
            raise Refused('registry.json: capabilities does not advertise "files" (rule 5)')
        self.name = field(registry, "name", str, "registry.json")
        self.url = registry.get("url")
        self.blob_url = registry.get("blob_url", DEFAULT_BLOB_URL)
        if not isinstance(self.blob_url, str) or "{digest}" not in self.blob_url:
            raise Refused("registry.json: blob_url does not contain {digest} (section 3.1)")
        index = self.document("index.json")
        # Reading: index.json has a format_version of its own. This reader expects the same one.
        if field(index, "format_version", int, "index.json") != FORMAT_VERSION:
            raise Refused(f"index.json: format_version is not {FORMAT_VERSION}")
        self.entries, self.listed, self.fetched = {}, {}, {}
        for entry in field(index, "entries", list, "index.json"):
            if not isinstance(entry, dict):
                raise Refused("index.json: an entry is not an object (section 3.2)")
            artifact = (entry.get("namespace"), entry.get("kind"), entry.get("name"))
            try:
                check_segments(*artifact)
            except Refused as error:
                raise Refused(f"index.json: {error}") from None
            if artifact in self.entries:
                raise Refused(f"index.json: two entries name {'/'.join(artifact)} (section 3.2)")
            self.entries[artifact] = entry

    def document(self, *segments, envelope=False):
        return load_json(os.path.join(self.directory, *segments), "/".join(segments), envelope)

    def versions(self, namespace, kind, name):
        """Section 3.3: one artifact's versions document, as (latest, entries by version)."""
        artifact = (namespace, kind, name)
        if artifact in self.listed:
            return self.listed[artifact]
        check_segments(*artifact)
        where = "artifacts/{}/{}/{}/versions.json".format(*artifact)
        document = self.document("artifacts", *artifact, "versions.json")
        # Reading: section 3.4 says the envelope's names equal its path. Nothing says it of
        # these three, but a versions document served for the wrong artifact is refused.
        if (document.get("namespace"), document.get("kind"), document.get("name")) != artifact:
            raise Refused(f"{where}: its namespace, kind and name do not match its path")
        rows = {}
        for row in field(document, "versions", list, where):
            if not isinstance(row, dict):
                raise Refused(f"{where}: a version entry is not an object")
            version = field(row, "version", str, where)
            check_segments(*artifact, version)
            field(row, "yanked", bool, where)
            # Reading: a status outside the section 3.3 table is refused, not taken as active.
            digest = DIGEST.fullmatch(field(row, "digest", str, where))
            if version in rows or not digest or row.get("status") not in STATUSES:
                raise Refused(f"{where}: {version} is listed twice, or has a malformed digest or status")
            rows[version] = row
        latest = field(document, "latest", str, where)
        allowed = newest(rows.values())
        if latest not in rows or (allowed and latest not in allowed):
            wanted = " or ".join(sorted(allowed)) or "a listed version"
            raise Refused(f"{where}: latest is {latest!a}, where section 3.3 requires {wanted}")
        self.listed[artifact] = (latest, rows)
        return self.listed[artifact]

    def row(self, namespace, kind, name, version):
        rows = self.versions(namespace, kind, name)[1]
        if version not in rows:
            raise Refused(f"{show((namespace, kind, name, version))} is not a listed version")
        return rows[version]

    def fetch(self, namespace, kind, name, version):
        """Section 6: the envelope, checked against its versions entry, and every file it names."""
        key = (namespace, kind, name, version)
        if key in self.fetched:
            return self.fetched[key]
        row, where = self.row(*key), show(key)
        envelope = self.document("artifacts", *key, "artifact.json", envelope=True)
        metadata = field(envelope, "metadata", dict, where)
        if envelope.get("apiVersion") != API_VERSION:
            raise Refused(f"{where}: apiVersion is not {API_VERSION} (section 3.4)")
        named = (metadata.get("namespace"), envelope.get("kind"), metadata.get("name"))
        if (*named, metadata.get("version")) != key:
            raise Refused(f"{where}: its kind and names do not match its path (section 3.4)")
        try:
            digest, catalog = content_digest(envelope), catalog_digest(envelope, row)
        except Refused as error:
            raise Refused(f"{where}: {error}") from None
        if digest != row["digest"]:
            raise Refused(f"{where}: the content digest is {digest}, not {row['digest']}")
        if metadata.get("digest", digest) != digest:
            raise Refused(f"{where}: metadata.digest is not the content digest, {digest}")
        if row.get("catalog_digest", catalog) != catalog:
            raise Refused(f"{where}: the catalog digest is {catalog}, not the one listed")
        files = field(envelope, "files", list, where)
        if not files or not all(isinstance(item, dict) for item in files):
            raise Refused(f"{where}: files[] is empty or holds what is not an object (section 3.4)")
        check_file_paths([field(item, "path", str, where) for item in files], where)
        for descriptor in files:
            self.read_file(os.path.join(self.directory, "artifacts", *key), descriptor, where)
        relationships = envelope.get("relationships", [])
        if not isinstance(relationships, list):
            raise Refused(f"{where}: relationships is not an array (section 3.4)")
        for edge in relationships:
            if not isinstance(edge, dict) or not isinstance(edge.get("rel_type"), str):
                raise Refused(f"{where}: a relationship has no rel_type (section 3.4)")
            if parse_ref(edge.get("to"))[3] is None:  # the relationship schema requires a version
                raise Refused(f"{where}: the relationship to {edge['to']} names no version")
        self.fetched[key] = envelope
        return envelope

    def read_file(self, folder, descriptor, where):
        """Sections 3.5, 3.6, 4.1 and 11: find one file's bytes and verify their size and digest."""
        path, digest = descriptor["path"], field(descriptor, "digest", str, where)
        size = field(descriptor, "size", int, where)
        if not DIGEST.fullmatch(digest) or size < 0:
            raise Refused(f"{where}: the file {path!a} has a malformed digest or size")
        if "urls" in descriptor:
            # Reading: section 3.5 stores the file at `path`, and sections 6 and 11 read the
            # relative entry of `urls`. Where the two differ this reader follows `urls`, and it
            # tries several entries in order, which the spec does not rank.
            urls = field(descriptor, "urls", list, where)
            places = [locate(folder, url, where) for url in urls]
        else:
            blob = self.blob_url.replace("{digest}", digest[len("sha256:"):])
            places = [locate(self.directory, blob, where)]
        problem = "has no location this offline reader can fetch"
        for place in filter(None, places):
            try:
                if file_digest(place, size) == (size, digest):
                    return
                problem = f"does not match its size and digest ({size} bytes, {digest})"
            except OSError:
                problem = "cannot be read"
        raise Refused(f"{where}: the file {path!a} {problem} (section 4.1)")

    def resolve(self, ref):
        """Sections 2.2, 3.3 and 6: one request, from a ref to verified bytes, with the versions
        its depends_on edges lead to. Returns {version key: notes for the user}."""
        namespace, kind, name, version = parse_ref(ref)
        pinned = version is not None
        if not pinned:
            version = self.versions(namespace, kind, name)[0]
        queue, done = [((namespace, kind, name, version), pinned, None)], {}
        while queue:
            key, pinned, parent = queue.pop(0)
            if key in done:
                continue  # section 11: each ref is resolved once, so a cycle ends where it began
            try:
                notes = [admit(key, self.row(*key), pinned, named=parent is None)]
                envelope = self.fetch(*key)
            except Refused as error:
                if parent is None:
                    raise
                raise type(error)(f"{error} (a depends_on of {show(parent)})") from None
            if parent:
                notes.append(f"depends_on of {show(parent)}")
            done[key] = [note for note in notes if note]
            for edge in envelope.get("relationships", []):
                # Reading: the spec names depends_on only in section 11. This reader takes the
                # target to be required, and the edge to pin it, since `to` names a version.
                if edge["rel_type"] == "depends_on":
                    queue.append((parse_ref(edge["to"]), True, key))
        return done

    def check_entry(self, artifact):
        """Section 3.2: an index entry agrees with the versions document it was generated from."""
        entry, (latest, rows) = self.entries[artifact], self.versions(*artifact)
        row = rows[latest]
        expected = {"latest": latest, "digest": row["digest"], "status": row["status"]}
        if "catalog_digest" in entry:
            expected["catalog_digest"] = catalog_digest(self.fetch(*artifact, latest), row)
        for name, value in expected.items():
            if entry.get(name) != value:
                found = f"{name} {entry.get(name)!a}, not {value!a}"
                raise Refused(f"index.json: {'/'.join(artifact)} has {found} (section 3.2)")

    def lineage(self, key, peers):
        """Section 3.4.1: say where a version came from. The edge informs and never fails a read."""
        for edge in self.fetched[key].get("relationships", []):
            if edge["rel_type"] != "derived_from":
                continue
            url = edge.get("registry_url")
            source = self if url in (None, self.url) else peers.get(url)
            if source is None:
                yield f"derived from {edge['to']} in {url!a}, a root this run was not given"
                continue
            try:
                listed = source.row(*parse_ref(edge["to"]))["digest"]
                source.fetch(*parse_ref(edge["to"]))
            except Refused as error:
                yield f"derived from {edge['to']}, which does not read: {error}"
                continue
            where = "" if source is self else f" in {url!a}"
            same = edge.get("digest", listed) == listed
            changed = "" if same else ", whose digest has changed"
            yield f"derived from {edge['to']}{where}{changed}"


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Read a registry as a second client would, from the file spec alone."
    )
    parser.add_argument("root", help="the registry's directory")
    parser.add_argument(
        "refs", nargs="*", metavar="ref",
        help="resolve only these, such as engineering/skill/pr-review",
    )
    parser.add_argument(
        "--peer", action="append", default=[], metavar="DIR",
        help="another root, read only to check a derived_from edge that names its url",
    )
    args = parser.parse_args(argv)
    try:
        root = Root(args.root)
        peers = {peer.url: peer for peer in map(Root, args.peer) if peer.url}
    except Refused as error:
        print(f"FAIL {error}")
        return 1
    summary = f"registry {root.name!a}, format {FORMAT_VERSION}, {len(root.entries)} catalog entries"
    print(f"{args.root}: {summary}")
    failed = set()

    def fail(error):
        if str(error) not in failed:
            failed.add(str(error))
            print(f"FAIL {error}")

    def report(key, notes):
        count = len(root.fetched[key]["files"])
        files = "1 file" if count == 1 else f"{count} files"
        print(f"  ok {show(key)} {root.row(*key)['digest']} ({files})")
        for note in [*notes, *root.lineage(key, peers)]:
            print(f"     note: {note}")

    for ref in args.refs or ["/".join(artifact) for artifact in root.entries]:
        try:
            done = root.resolve(ref)
        except Withheld as error:
            # In a catalog run, a withheld version is the root working as designed.
            print(f"{ref}: not resolved: {error}")
            if args.refs:
                failed.add(str(error))
            continue
        except Refused as error:
            fail(error)
            continue
        print(f"{ref} -> {next(iter(done))[3]}")
        for key, notes in done.items():
            report(key, notes)
    if not args.refs:
        print("every other listed version, as a lockfile could pin it")
        for artifact in root.entries:
            seen = set(root.fetched)
            try:
                root.check_entry(artifact)
                versions = root.versions(*artifact)[1]
            except Refused as error:
                fail(error)
                continue
            for key in [(*artifact, version) for version in versions]:
                try:
                    if key not in seen:
                        root.fetch(*key)
                        report(key, filter(None, [state(root.row(*key))]))
                except Refused as error:
                    fail(error)
    files = sum(len(envelope["files"]) for envelope in root.fetched.values())
    print(f"read {len(root.fetched)} versions and {files} files, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
