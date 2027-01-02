import { createHash } from "node:crypto";
import { type FileHandle, open } from "node:fs/promises";
import { EXECUTABLE } from "#adapter/files.ts";
import { AiregError, ErrorCode } from "#core/errors.ts";
import { sha256Hex } from "#core/fs/hash.ts";
import { NAME, releaseBinary } from "#core/product.ts";
import { userAgent } from "#core/user-agent.ts";
import {
  artifactNamed,
  MAX_MANIFEST_BYTES,
  type ReleaseManifest,
  verifyManifest,
} from "./manifest.ts";
import { artifactUrl, manifestUrl } from "./origin.ts";
import { requireReleasePlatform } from "./platform.ts";
import type { ReleaseStamp } from "./stamp.ts";

export interface ManifestPlan {
  readonly kind: "manifest";
  readonly url: string;
  readonly name: string;
  readonly sha256: string;
  readonly size: number;
}

export async function fetchManifest(
  stamp: ReleaseStamp,
  $fetch: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<ReleaseManifest> {
  const url = manifestUrl(stamp.origin, stamp.channel);
  if (url === undefined)
    throw new AiregError(`No release manifest URL for the ${stamp.channel} channel.`, {
      code: ErrorCode.Unavailable,
    });
  const body = await fetchOriginBytes(url, MAX_MANIFEST_BYTES, $fetch, signal);
  const manifest = verifyManifest(new TextDecoder().decode(body), stamp.keys, stamp.channel);
  if (manifest.adapter !== undefined)
    throw new AiregError(`The release server offered adapter ${manifest.adapter}, not ${NAME}.`, {
      code: ErrorCode.Integrity,
    });
  return manifest;
}

export function manifestPlan(stamp: ReleaseStamp, manifest: ReleaseManifest): ManifestPlan {
  const name = releaseBinary(requireReleasePlatform());
  const entry = artifactNamed(manifest, name);
  if (entry === undefined)
    throw new AiregError(`Release ${manifest.version} has no ${name}.`, {
      code: ErrorCode.Unavailable,
    });
  const url = artifactUrl(stamp.origin, manifest.version, name);
  if (url === undefined)
    throw new AiregError(`Release ${manifest.version} has no download URL.`, {
      code: ErrorCode.Unavailable,
    });
  return { kind: "manifest", url, name, sha256: entry.sha256, size: entry.size };
}

export async function downloadArtifact(
  plan: ManifestPlan,
  $fetch: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  const bytes = await fetchOriginBytes(plan.url, plan.size, $fetch, signal);
  assertPlanned(plan, bytes.byteLength, sha256Hex(bytes));
  return bytes;
}

/**
 * Streamed to `path`, which must not exist yet, so a release binary is never held in memory.
 * A failure can leave part of the file there, so the caller lands it only once this returns.
 */
export async function downloadArtifactTo(
  plan: ManifestPlan,
  path: string,
  $fetch: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<void> {
  const hash = createHash("sha256");
  const file = await open(path, "wx", EXECUTABLE);
  try {
    const size = await readOrigin(plan.url, plan.size, $fetch, signal, async (chunk) => {
      hash.update(chunk);
      await writeAll(file, chunk);
    });
    assertPlanned(plan, size, hash.digest("hex"));
    await file.sync();
  } finally {
    await file.close();
  }
}

/** One write may take only part of a chunk. */
async function writeAll(file: FileHandle, chunk: Uint8Array): Promise<void> {
  for (let at = 0; at < chunk.byteLength; ) {
    at += (await file.write(chunk, at, chunk.byteLength - at)).bytesWritten;
  }
}

function assertPlanned(plan: ManifestPlan, size: number, sha256: string): void {
  if (size !== plan.size)
    throw new AiregError(`The download of ${plan.name} is the wrong size.`, {
      code: ErrorCode.Integrity,
    });
  if (sha256 !== plan.sha256)
    throw new AiregError(`The download of ${plan.name} failed its checksum.`, {
      code: ErrorCode.Integrity,
    });
}

export async function fetchOriginBytes(
  url: string,
  limit: number,
  $fetch: typeof fetch,
  signal: AbortSignal | undefined,
): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  await readOrigin(url, limit, $fetch, signal, (chunk) => {
    chunks.push(chunk);
  });
  return new Uint8Array(Buffer.concat(chunks));
}

/**
 * Hands on each chunk as it arrives and returns the size.
 * Refuses redirects: following one turns a derived URL back into an arbitrary-URL fetch.
 */
async function readOrigin(
  url: string,
  limit: number,
  $fetch: typeof fetch,
  signal: AbortSignal | undefined,
  take: (chunk: Uint8Array) => void | Promise<void>,
): Promise<number> {
  signal?.throwIfAborted();
  const response = await $fetch(url, {
    headers: { Accept: "application/octet-stream", "User-Agent": userAgent() },
    redirect: "error",
    ...(signal === undefined ? {} : { signal }),
  });
  const declared = Number(response.headers.get("content-length") ?? Number.NaN);
  if (!response.ok || (Number.isFinite(declared) && declared > limit)) {
    // The error thrown next says what went wrong; a failed cancel adds nothing to it.
    await response.body?.cancel().catch(() => {});
    if (!response.ok)
      throw new AiregError(`The release server answered ${response.status} for ${url}.`, {
        code: ErrorCode.Unavailable,
      });
    throw new AiregError(`${url} is over its limit.`, { code: ErrorCode.Integrity });
  }
  if (response.body === null) {
    signal?.throwIfAborted();
    return 0;
  }
  const reader = response.body.getReader();
  const abort = (): void => {
    // The read in flight rejects with the abort reason; a failed cancel adds nothing to it.
    void reader.cancel(signal?.reason).catch(() => {});
  };
  signal?.addEventListener("abort", abort, { once: true });
  let size = 0;
  try {
    for (;;) {
      signal?.throwIfAborted();
      const { done, value } = await reader.read();
      signal?.throwIfAborted();
      if (done) break;
      if (size + value.byteLength > limit)
        throw new AiregError(`${url} is over its limit.`, { code: ErrorCode.Integrity });
      await take(value);
      size += value.byteLength;
    }
    return size;
  } catch (error) {
    // The error that ended the read is the one to report.
    await reader.cancel(error).catch(() => {});
    throw error;
  } finally {
    signal?.removeEventListener("abort", abort);
    reader.releaseLock();
  }
}
