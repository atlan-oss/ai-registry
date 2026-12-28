import { expect, test } from "vitest";
import type { UiArtifact } from "../../../src/cli/ui/protocol.ts";
import { visible } from "./state.ts";
import type { View } from "./url-state.ts";

const BY_VERSION: View = {
  mode: "artifacts",
  selected: undefined,
  query: "",
  namespace: undefined,
  target: undefined,
  sort: "version",
  audit: "all",
};

const artifact = (name: string, version: string, installedVersion: string) =>
  ({ name, version, installedVersion }) as UiArtifact;

test("sorting by version follows the versions the list shows", () => {
  const artifacts = [
    artifact("behind", "3.0.0", "1.0.0"),
    artifact("current", "2.0.0", "2.0.0"),
    artifact("not-installed", "1.5.0", ""),
  ];
  expect(visible(artifacts, BY_VERSION).map(({ name }) => name)).toEqual([
    "current",
    "not-installed",
    "behind",
  ]);
});
