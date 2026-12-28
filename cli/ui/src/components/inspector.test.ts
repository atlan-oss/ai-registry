import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, test } from "vitest";
import type { UiArtifact } from "../../../src/cli/ui/protocol.ts";
import { Inspector } from "./inspector.tsx";

const REVIEW: UiArtifact = {
  key: "acme/engineering/skill/pr-review",
  name: "pr-review",
  namespace: "engineering",
  registry: "acme",
  kind: "skill",
  version: "1.2.0",
  installedVersion: "1.1.0",
  description: "",
  state: "ok",
  detail: "",
  digest: "",
  diskDigest: "",
  path: "",
  links: [],
  harnesses: [],
  listed: true,
  removable: true,
  carriedBy: undefined,
};

/** What a person reads in the header, then in everything under it. */
function shown(artifact: UiArtifact): [header: string, details: string] {
  const inspector = createElement(Inspector, {
    artifact,
    onInstall: () => {},
    onRemove: () => {},
  });
  const page = renderToStaticMarkup(
    createElement(QueryClientProvider, { client: new QueryClient() }, inspector),
  );
  const [header = "", details = ""] = page
    .split("</header>")
    .map((part) => part.replace(/<[^>]+>/g, " "));
  return [header, details];
}

describe("the inspector's version", () => {
  test("is the installed one while the registry serves a newer one", () => {
    const [header, details] = shown(REVIEW);
    expect(header).toContain("Installed, matches the lockfile");
    expect(header).toContain("1.1.0");
    expect(header).not.toContain("1.2.0");
    expect(details).toMatch(/Registry version\s+1\.2\.0/);
  });

  test("is the registry's for an artifact that is not installed", () => {
    const [header] = shown({ ...REVIEW, state: "available", installedVersion: "" });
    expect(header).toContain("1.2.0");
  });
});
