import { readFile, readdir, lstat, realpath, mkdtemp, writeFile, rm } from "node:fs/promises";
import { existsSync } from "node:fs";
import { join, relative, isAbsolute, sep } from "node:path";
import { tmpdir } from "node:os";
import { parseSeilxJson } from "./profile.ts";
import { canonicalJson } from "./canonicalize.ts";
import { sha256Hex, publicKeyFingerprintSpkiSha256 } from "./hash.ts";
import { loadPublicKey, verifyBytes } from "./sign.ts";
import { haveOpenssl, readTimestampGenTime, verifyTimestamp } from "./tsr.ts";
/**
 * Canonical SEILX public-key fingerprint helper.
 *
 * The fingerprint is SHA-256 over the DER-encoded SubjectPublicKeyInfo
 * (SPKI-DER) bytes of the Ed25519 public key — never over the PEM text —
 * so whitespace or line-ending variants of the same key produce the same
 * fingerprint. Shared implementation lives in ./hash.ts.
 */
const publicKeyFingerprint = publicKeyFingerprintSpkiSha256;

export interface VerifyReport {
  ok: boolean;
  checks: Array<{ name: string; ok: boolean; warn?: boolean; note?: boolean; detail: string; file?: string }>;
}

export type OrderStatus = "PASS" | "WARN" | "FAIL";

/**
 * Pure construction-order check. Given the association anchor time and a
 * map of source-artifact anchor times, return PASS only when association
 * is strictly later than every source, WARN on any tie (order not
 * demonstrable at TSA granularity), FAIL if any source is later than
 * association.
 */
export function checkAnchorOrder(
  associationTime: Date,
  sourceTimes: Record<string, Date>,
): { status: OrderStatus; detail: string } {
  const at = associationTime.getTime();
  let status: OrderStatus = "PASS";
  let detail = "association strictly later than every source anchor.";
  for (const [name, t] of Object.entries(sourceTimes)) {
    const dt = t.getTime();
    if (dt > at) {
      return {
        status: "FAIL",
        detail: `${name} genTime (${t.toISOString()}) is AFTER association genTime (${associationTime.toISOString()}).`,
      };
    }
    if (dt === at && status !== "FAIL") {
      status = "WARN";
      detail = `anchor order not demonstrable at TSA time granularity: ${name} and association share the same asserted second (${associationTime.toISOString()}).`;
    }
  }
  return { status, detail };
}

export interface VerifyOptions {
  externalKeyPath?: string;
  /**
   * Fetch the external key over HTTPS. The tool downloads the PEM, records the
   * URL and byte-length in the report, and treats it exactly like an
   * `externalKeyPath` for fingerprint comparison. Convenience only — the
   * evidence value comes from the fingerprint match, not from the URL.
   */
  externalKeyUrl?: string;
  /**
   * A SHA-256 fingerprint (hex, over the SPKI-DER bytes) supplied out-of-band
   * (release notes, DNS TXT, signed announcement). If set, the packet's
   * public key must match this value; if `externalKeyPath` / `externalKeyUrl`
   * is also set, the downloaded key must ALSO match. Any mismatch → FAIL.
   */
  externalFingerprint?: string;
  /**
   * Verification profile. Default (undefined) requires temporal anchoring:
   * a packet with no RFC 3161 timestamps FAILS. Set to "integrity-only" to
   * deliberately verify internal integrity without requiring temporal
   * anchoring — the missing anchoring is then reported as WARN, not FAIL.
   */
  profile?: string;
  tsaCaPath?: string;
  tsaCaSha256?: string;
  manifestSha256?: string;
}

export async function verifyPacket(dir: string, opts: VerifyOptions = {}): Promise<VerifyReport> {
  const checks: VerifyReport["checks"] = [];
  const fail = (name: string, detail: string, file?: string) =>
    checks.push({ name, ok: false, detail, file });
  const pass = (name: string, detail: string, file?: string) =>
    checks.push({ name, ok: true, detail, file });
  const warn = (name: string, detail: string, file?: string) =>
    checks.push({ name, ok: true, warn: true, detail, file });

  const note = (name: string, detail: string, file?: string) =>
    checks.push({ name, ok: true, note: true, detail, file });

  // Fixed synthetic reference profile. Do not follow package-controlled paths.
  const core = ["evidence.json", "neomundi_artifact.json", "association.json",
    "signature.sig", "public_key.pem", "signing_info.json"];
  const covered = [...core, "README.md", "verify.md"];
  const required = new Set([...covered, "manifest.json"]);
  const allowed = new Set([...required, "hashes.sha256", "README.md", "verify.md",
    "REVIEW.md", "timestamps/README.md", "timestamps/tsa_ca.pem", "timestamps/tsa.crt",
    ...["evidence", "neomundi", "association"].flatMap(n => [
      "timestamps/" + n + ".tsr", "timestamps/" + n + ".tsq"])]);
  const present = new Set<string>();
  let root: string;
  try { root = await realpath(dir); } catch (e) {
    fail("package:path", String(e)); return { ok: false, checks };
  }
  async function inventory(folder: string, prefix = ""): Promise<void> {
    for (const entry of await readdir(folder)) {
      const file = prefix + entry;
      const full = join(folder, entry);
      const info = await lstat(full);
      if (info.isSymbolicLink() || (!info.isFile() && !info.isDirectory())) {
        throw new Error("Unsupported link or special file: " + file);
      }
      if (info.isDirectory()) await inventory(full, file + "/");
      else present.add(file);
    }
  }
  try {
    await inventory(root);
  } catch (e) {
    fail("package:path", String(e));
    return { ok: false, checks };
  }
  for (const file of present) {
    if (!allowed.has(file)) warn("package:unlisted", "Not covered by the fixed reference profile.", file);
    else if (!required.has(file) && file !== "hashes.sha256" && !file.endsWith(".tsr")) {
      note("package:auxiliary", "Known auxiliary file; not authenticated by the manifest or signature.", file);
    }
  }
  const hashes = new Map<string, string>();
  try {
    const raw = await readFile(join(root, "hashes.sha256"), "utf8");
    for (const line of raw.split(/\r?\n/).filter(l => l.trim())) {
      const m = line.match(/^([a-f0-9]{64})  (.+)$/);
      if (!m) { fail("hashes.sha256:format", "Malformed checksum line."); continue; }
      const [, expected, file] = m;
      if (!required.has(file) || hashes.has(file)) {
        fail("hashes.sha256:entries", "Unexpected or duplicate entry.", file);
        continue;
      }
      hashes.set(file, expected);
      if (!present.has(file)) {
        fail("hashes.sha256:missing", "Required file missing.", file);
        continue;
      }
      const actual = sha256Hex(await readFile(join(root, file)));
      if (actual !== expected) fail("hashes.sha256:mismatch", "SHA-256 mismatch.", file);
      else pass("hashes.sha256", "Listed file matches checksum.", file);
    }
    for (const file of required) {
      if (!hashes.has(file)) fail("hashes.sha256:required", "Required checksum absent.", file);
    }
  } catch (e) {
    fail("hashes.sha256:load", String(e));
  }

  try {
    const raw = await readFile(join(root, "manifest.json"));
    const manifest = parseSeilxJson(raw.toString("utf8")) as any;
    if (manifest.schema_version !== "seilx-manifest/0.1" ||
        manifest.synthetic !== true || manifest.canonicalization !== "RFC8785" ||
        manifest.hash_algorithm !== "SHA-256" || !Array.isArray(manifest.files)) {
      throw new Error("Invalid reference manifest schema or synthetic flag.");
    }
    const manifestPaths = new Set<string>();
    const metadata = new Set(["hashes.sha256", "timestamps/"]);
    for (const item of manifest.files) {
      if (!item || typeof item.path !== "string" ||
          manifestPaths.has(item.path) || (!covered.includes(item.path) && !metadata.has(item.path))) {
        throw new Error("Invalid or duplicate manifest entry.");
      }
      manifestPaths.add(item.path);
      if (covered.includes(item.path) &&
          (!hashes.has(item.path) || item.hash !== hashes.get(item.path))) {
        throw new Error("Manifest checksum disagrees for " + item.path);
      }
    }
    for (const f of [...covered, ...metadata]) {
      if (!manifestPaths.has(f)) throw new Error("Missing manifest entry: " + f);
    }
    pass("manifest:structure", "Manifest structure and core checksum references agree.");
    if (opts.manifestSha256 !== undefined) {
      if (!/^[a-f0-9]{64}$/i.test(opts.manifestSha256) ||
          sha256Hex(raw) !== opts.manifestSha256.toLowerCase()) {
        fail("manifest:anchor", "Manifest differs from the caller-supplied digest.");
      } else pass("manifest:anchor", "Manifest matches caller-supplied digest; external provenance is caller's responsibility.");
    } else warn("manifest:anchor", "Manifest checksum is packet-local; no external digest supplied.");
  } catch (e) {
    fail("manifest:structure", String(e), "manifest.json");
  }

  // 2. Association references artifacts by their canonical SHA-256.
  let associationBytes: Buffer | null = null;
  try {
    associationBytes = await readFile(join(dir, "association.json"));
    const association = parseSeilxJson(associationBytes.toString("utf8")) as any;
    if (association.schema_version !== "seilx-association/0.1" || association.synthetic !== true ||
        association.hash_algorithm !== "SHA-256" || !Array.isArray(association.artifacts) ||
        association.artifacts.length !== 2) throw new Error("Invalid reference association schema.");
    const expectedRefs = new Set(["evidence.json", "neomundi_artifact.json"]);
    for (const ref of association.artifacts) {
      if (!ref || !expectedRefs.delete(ref.file) || typeof ref.hash !== "string" ||
          !/^sha256:[a-f0-9]{64}$/.test(ref.hash)) throw new Error("Invalid, duplicate or unexpected association reference.");
    }
    if (association.canonicalization !== "RFC8785") {
      fail(
        "association:canonicalization",
        `association.canonicalization is ${association.canonicalization}, expected RFC8785`,
        "association.json",
      );
    }
    for (const ref of association.artifacts ?? []) {
      const refFile = ref.file as string;
      const expectedHash = String(ref.hash).replace(/^sha256:/, "");
      const p = join(dir, refFile);
      if (!existsSync(p)) {
        fail("association:missing", `Association references missing file`, refFile);
        continue;
      }
      // The referenced artifact is itself canonical JSON — re-canonicalise and hash.
      const parsed = parseSeilxJson(await readFile(p, "utf8"));
      const canonBytes = canonicalJson(parsed);
      const actual = sha256Hex(canonBytes);
      if (actual !== expectedHash) {
        fail(
          "association:hash",
          `Association hash mismatch for ${refFile}. Expected ${expectedHash}, got ${actual}. Artifact modified or not RFC 8785 canonical.`,
          refFile,
        );
      } else {
        pass("association:hash", `OK ${refFile} matches association hash`, refFile);
      }
    }
  } catch (e) {
    fail("association:load", `Could not read association.json: ${(e as Error).message}`, "association.json");
  }

  // 3. Signature over canonical(association.json).
  try {
    if (!associationBytes) throw new Error("association.json unavailable");
    // Signature is over the RFC 8785 canonical bytes of association.json.
    // Re-parse + re-canonicalise so a re-serialisation cannot slip past.
    const canon = canonicalJson(parseSeilxJson(associationBytes.toString("utf8")));
    const sig = await readFile(join(dir, "signature.sig"));
    const pub = await loadPublicKey(join(dir, "public_key.pem"));
    const ok = verifyBytes(pub, canon, sig);
    if (ok) {
      pass("signature", "Ed25519 signature over canonical association.json is valid.", "signature.sig");
    } else {
      fail(
        "signature",
        "Ed25519 signature over canonical association.json is INVALID. Association or signature has been modified.",
        "signature.sig",
      );
    }
  } catch (e) {
    fail("signature", `Could not verify signature: ${(e as Error).message}`, "signature.sig");
  }

  // 3b. Identity binding — is the public key tied to a published identity,
  // or was it generated ad-hoc for this packet? A signature by a packet-local
  // key proves only "whoever built this packet built this packet"; it does
  // NOT prove authorship by SEILX unless the key can be recognised
  // independently of the packet.
  try {
    const infoRaw = await readFile(join(dir, "signing_info.json"), "utf8");
    const info = parseSeilxJson(infoRaw) as any;
    const binding = info.identity_binding;
    const packetPubPem = await readFile(join(dir, "public_key.pem"), "utf8");
  const packetFp = publicKeyFingerprint(packetPubPem);
    // Load an external key from either a file or an HTTPS URL (or both — they
    // must agree). Downloaded content is compared to the packet key in the
    // same way as a locally-supplied file: the security value is the
    // fingerprint match, not the transport.
    let externalPem: string | null = null;
    let externalSource = "";
    if (opts.externalKeyPath) {
      externalPem = (await readFile(opts.externalKeyPath, "utf8")).trim();
      externalSource = opts.externalKeyPath;
    }
    if (opts.externalKeyUrl) {
      if (!/^https:\/\//i.test(opts.externalKeyUrl)) {
        fail(
          "identity",
          `--external-key-url must be https:// (got ${opts.externalKeyUrl}).`,
          "signing_info.json",
        );
      } else {
        try {
          const resp = await fetch(opts.externalKeyUrl);
          if (!resp.ok) throw new Error(`HTTP ${resp.status} ${resp.statusText}`);
          const fetched = (await resp.text()).trim();
          if (externalPem && externalPem !== fetched) {
            fail(
              "identity",
              `--external-key file and --external-key-url returned DIFFERENT public keys. Reject.`,
              "signing_info.json",
            );
            externalPem = null;
          } else {
            externalPem = fetched;
            externalSource = externalSource
              ? `${externalSource} + ${opts.externalKeyUrl}`
              : opts.externalKeyUrl;
          }
        } catch (e) {
          fail(
            "identity",
            `Failed to download --external-key-url ${opts.externalKeyUrl}: ${(e as Error).message}`,
            "signing_info.json",
          );
        }
      }
    }

    // Optional out-of-band fingerprint. Must match the packet key AND (if
    // supplied) the external key.
    if (opts.externalFingerprint) {
      const expected = opts.externalFingerprint.toLowerCase().replace(/^sha256:/, "");
      if (expected !== packetFp) {
        fail(
          "identity",
          `Out-of-band fingerprint (${expected}) does NOT match packet public_key.pem fingerprint (${packetFp}). Reject.`,
          "signing_info.json",
        );
      } else if (externalPem && publicKeyFingerprint(externalPem) !== expected) {
        fail(
          "identity",
          `Out-of-band fingerprint (${expected}) does NOT match externally supplied key (sha256=${publicKeyFingerprint(externalPem)}).`,
          "signing_info.json",
        );
      } else if (!externalPem) {
        pass(
          "identity",
          `Packet public_key.pem fingerprint matches out-of-band SHA-256 (${expected}). Caller-supplied fingerprint matches; identity provenance is caller responsibility.`,
          "signing_info.json",
        );
      }
    }

    if (externalPem) {
      // Independent retrieval was performed by the operator. Compare fingerprints.
      const externalFp = publicKeyFingerprint(externalPem);
      if (externalFp === packetFp) {
        pass(
          "identity",
          `External public key (${externalSource}) fingerprint matches packet public_key.pem (sha256=${packetFp}). Caller-supplied key matches; identity provenance is not established by this check alone.`,
          "signing_info.json",
        );
      } else {
        fail(
          "identity",
          `External public key fingerprint (${externalFp}) does NOT match packet fingerprint (${packetFp}). Signing key is not the claimed identity.`,
          "signing_info.json",
        );
      }
    } else if (opts.externalFingerprint) {
      // Already handled above.
    } else if (binding === "published") {
      const id = info.identity ?? {};
      const sources = Array.isArray(id.source_urls) ? id.source_urls.join(", ") : "(none listed)";
      warn(
        "identity",
        `Signing key claims to be published as "${id.key_id ?? "?"}" by "${id.publisher ?? "?"}", but this verifier did not perform independent retrieval. An identity.json full of URLs is metadata, not verification — it cannot upgrade identity to PASS on its own. Fetch the key from: ${sources} and re-run with --external-key <path> to compare fingerprints (packet fingerprint sha256=${packetFp}).`,
        "signing_info.json",
      );
    } else if (binding === "ephemeral-packet-local" || !binding) {
      warn(
        "identity",
        `Signing key is packet-local (ephemeral). The signature proves internal consistency of this packet only — it is NOT bound to a published SEILX identity. Publish the key at a stable location and re-run with --external-key <path>. Packet fingerprint sha256=${packetFp}.`,
        "signing_info.json",
      );
    } else {
      warn("identity", `Unknown identity_binding value: ${binding}`, "signing_info.json");
    }
  } catch (e) {
    warn("identity", `Could not read signing_info.json: ${(e as Error).message}`, "signing_info.json");
  }

  // Fixed targets, complete token set, caller-controlled and pinned CA bytes.
  const pairs = [["evidence.tsr", "evidence.json"],
    ["neomundi.tsr", "neomundi_artifact.json"], ["association.tsr", "association.json"]];
  if (opts.profile !== undefined && opts.profile !== "integrity-only") {
    fail("profile", "Unknown verification profile.");
  }
  const actualTokens = [...present].filter(f => f.startsWith("timestamps/") && f.endsWith(".tsr"));
  const expectedTokens = new Set(pairs.map(([token]) => "timestamps/" + token));
  for (const f of present) {
    if (f.startsWith("timestamps/") && (f.endsWith(".for") ||
        (f.endsWith(".tsr") && !expectedTokens.has(f)))) {
      fail("timestamps:target", "Unexpected token or target override.", f);
    }
  }
  if (!actualTokens.length) {
    if (opts.profile === "integrity-only") warn("timestamps", "No temporal evidence supplied; integrity-only.");
    else fail("timestamps", "Required timestamps absent.");
  } else {
    for (const f of expectedTokens) {
      if (!present.has(f)) fail("timestamps:required", "Required timestamp absent.", f);
    }
    if (!opts.tsaCaPath || !opts.tsaCaSha256) {
      if (opts.tsaCaPath || opts.tsaCaSha256 || opts.profile !== "integrity-only") {
        fail("timestamps:trust", "An external CA file and its independently established SHA-256 are both required.");
      } else warn("timestamps:trust", "No external TSA trust established; temporal verification not performed.");
    } else {
      let temp: string | undefined;
      try {
        const caReal = await realpath(opts.tsaCaPath);
        const rel = relative(root, caReal);
        if (!isAbsolute(rel) && rel !== ".." && !rel.startsWith(".." + sep)) {
          throw new Error("CA file must be outside the evidence packet.");
        }
        const caBytes = await readFile(caReal);
        if (!/^[a-f0-9]{64}$/i.test(opts.tsaCaSha256) ||
            sha256Hex(caBytes) !== opts.tsaCaSha256.toLowerCase()) {
          throw new Error("CA digest mismatch.");
        }
        if (present.has("timestamps/tsa_ca.pem")) {
          const bundled = await readFile(join(root,"timestamps","tsa_ca.pem"));
          if (!bundled.equals(caBytes)) {
            warn("timestamps:bundled-ca", "Bundled CA differs from the caller-pinned CA; only the caller-pinned CA is used.", "timestamps/tsa_ca.pem");
          }
        }
        if (!haveOpenssl()) throw new Error("OpenSSL unavailable.");
        temp = await mkdtemp(join(tmpdir(), "seilx-ca-"));
        const caFile = join(temp, "pinned-ca.pem");
        await writeFile(caFile, caBytes, { flag: "wx" });
        pass("timestamps:trust", "CA bytes match caller-supplied digest; trust provenance is caller's responsibility.");
        const genTimes: Record<string, Date> = {};
        for (const [token, data] of pairs) {
          if (!present.has("timestamps/" + token) || !present.has(data)) continue;
          const tokenPath = join(root, "timestamps", token);
          const v = verifyTimestamp(join(root, data), tokenPath, caFile, join(root, "timestamps", "tsa.crt"));
          if (!v.ok) { fail("timestamps:verify", v.stderr || v.stdout, token); continue; }
          const gt = readTimestampGenTime(tokenPath);
          if (!gt) { fail("timestamps:time", "No parseable authenticated genTime.", token); continue; }
          pass("timestamps:verify", "Token verified against caller-pinned CA.", token);
          genTimes[token] = gt;
        }
        if (Object.keys(genTimes).length === pairs.length) {
          const order = checkAnchorOrder(genTimes["association.tsr"], {
            "evidence.tsr": genTimes["evidence.tsr"], "neomundi.tsr": genTimes["neomundi.tsr"] });
          const detail = order.detail + " Token time ordering is not proof of artifact creation order.";
          if (order.status === "FAIL") fail("timestamps:order", detail);
          else if (order.status === "WARN") warn("timestamps:order", detail);
          else pass("timestamps:order", detail);
        }
      } catch (e) { fail("timestamps:trust", String(e)); }
      finally { if (temp) await rm(temp, { recursive: true, force: true }); }
    }
  }

  return { ok: checks.every((c) => c.ok), checks };
}

export function formatReport(r: VerifyReport): string {
  const lines: string[] = [];
  for (const c of r.checks) {
    const tag = !c.ok ? "FAIL" : c.warn ? "WARN" : c.note ? "NOTE" : "PASS";
    lines.push(`${tag}  ${c.name}${c.file ? `  [${c.file}]` : ""}: ${c.detail}`);
  }
  const warns = r.checks.filter((c) => c.ok && c.warn);
  lines.push("");
  if (!r.ok) {
    lines.push("VERIFICATION FAILED — see FAIL lines above.");
  } else if (warns.length > 0) {
    lines.push(
      `VERIFIED with ${warns.length} warning(s) — see WARN lines above; warned claims are not established.`,
    );
  } else {
    lines.push("VERIFIED — applicable checks passed. NOTE entries are unverified auxiliary material, not attested content.");
  }
  return lines.join("\n");
}

/**
 * Machine-readable verification report. Stable shape intended for CI,
 * downstream tooling and audit logs. Human-facing formatter output is
 * NOT a supported interface — parse this instead.
 */
export interface VerifyReportJson {
  schema_version: "seilx-verify-report/0.2";
  tool: { name: "seilx"; version: string };
  verified_at: string;
  packet_dir: string;
  ok: boolean;
  summary: {
    pass: number;
    warn: number;
    fail: number;
    note: number;
    status: "PASS" | "WARN" | "FAIL";
  };
  checks: Array<{
    name: string;
    status: "PASS" | "WARN" | "FAIL" | "NOTE";
    detail: string;
    file?: string;
  }>;
}

export function toJsonReport(
  r: VerifyReport,
  packetDir: string,
  toolVersion: string,
): VerifyReportJson {
  const checks = r.checks.map((c) => ({
    name: c.name,
    status: (!c.ok ? "FAIL" : c.warn ? "WARN" : c.note ? "NOTE" : "PASS") as "PASS" | "WARN" | "FAIL" | "NOTE",
    detail: c.detail,
    ...(c.file ? { file: c.file } : {}),
  }));
  const pass = checks.filter((c) => c.status === "PASS").length;
  const warn = checks.filter((c) => c.status === "WARN").length;
  const fail = checks.filter((c) => c.status === "FAIL").length;
  const note = checks.filter((c) => c.status === "NOTE").length;
  const status: "PASS" | "WARN" | "FAIL" = fail > 0 ? "FAIL" : warn > 0 ? "WARN" : "PASS";
  return {
    schema_version: "seilx-verify-report/0.2",
    tool: { name: "seilx", version: toolVersion },
    verified_at: new Date().toISOString(),
    packet_dir: packetDir,
    ok: r.ok,
    summary: { pass, warn, fail, note, status },
    checks,
  };
}