import type { Finding, ScannedFile, TextRule } from "../types";
import { isSourceFile, isEnvFile, isEnvLike } from "../scope";
import { scanChunks, clipName, describeLength } from "../masking";
import { decodeJwt, findJwtLiterals, findServiceRoleJwtLiterals, payloadRole } from "../jwt";

// A narrow, Supabase-specific committed-secret check. General secret scanning is
// gitleaks' job; this rule exists because a Supabase scanner should catch Supabase's
// OWN credential formats. It fires on:
//   * an sb_secret_* or sbp_* (personal-access-token) key — anywhere;
//   * a PEM private-key block — anywhere;
//   * a service_role JWT sitting in an env file OR an env template — in SOURCE files
//     that signal is owned by KEY_SERVICE_ROLE_CLIENT (critical), so we only take the
//     env-shaped case here to avoid double-reporting the same token;
//   * a key-like NAME assigned a non-empty value in a REAL env file only — never in a
//     template, whose placeholder values are expected and would be pure noise.
// Evidence never shows the value: the matched format and a length are enough.

const SB_SECRET_RE = /sb_secret_[A-Za-z0-9_-]{10,}/g;
const SBP_RE = /sbp_[A-Za-z0-9_-]{10,}/g;
const PEM_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const ENV_ASSIGN_RE = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/;

const REMEDIATION =
  "Remove this credential from version control and rotate it — treat it as compromised " +
  "the moment it was committed. Load secrets from the deployment environment instead, and " +
  "let a dedicated tool like gitleaks (or GitHub push protection) cover general secrets.";

function looksLikeSecretName(name: string): boolean {
  const upper = name.toUpperCase();
  if (/SERVICE_ROLE|SECRET|PRIVATE_KEY|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY/.test(upper)) {
    return true;
  }
  return upper.endsWith("_KEY");
}

// A placeholder or empty assignment is not a leak. Dequote a single surrounding pair,
// ignore comment-only or blank values, and require a real minimum length so `KEY=` or
// `KEY=""` does not fire.
function valueLooksPresent(value: string): boolean {
  let v = value.trim();
  if (v === "" || v.startsWith("#")) return false;
  const quote = v[0];
  if ((quote === '"' || quote === "'") && v.length >= 2 && v.endsWith(quote)) {
    v = v.slice(1, -1).trim();
  }
  if (v === "") return false;
  return v.length >= 6;
}

// Some assigned values are credentials BY DESIGN, not leaks: the anon key is the
// public, logged-out role meant to ship in every client bundle, and sb_publishable_*
// is Supabase's publishable-key format. A JWT whose payload asserts role "anon" (or
// an undecodable/non-JWT value that merely looks key-shaped) is exempt — everything
// else with a secret-shaped name and a real value still fires.
function valueIsPublicByDesign(rawValue: string): boolean {
  let v = rawValue.trim();
  const quote = v[0];
  if ((quote === '"' || quote === "'") && v.length >= 2 && v.endsWith(quote)) {
    v = v.slice(1, -1).trim();
  }
  if (v.startsWith("sb_publishable_")) return true;
  for (const literal of findJwtLiterals(v)) {
    const decoded = decodeJwt(literal);
    if (decoded !== null && payloadRole(decoded.payload) === "anon") return true;
  }
  return false;
}

function pushSecret(
  findings: Finding[],
  file: ScannedFile,
  line: number,
  evidence: string,
  object?: string,
): void {
  findings.push({
    ruleId: "SECRET_COMMITTED",
    severity: "high",
    file: file.path,
    line,
    ...(object !== undefined ? { object } : {}),
    evidence,
    remediation: REMEDIATION,
  });
}

export const secretCommitted: TextRule = (files: ScannedFile[]): Finding[] => {
  const findings: Finding[] = [];

  for (const file of files) {
    const envLike = isEnvLike(file.path); // real env OR template
    const realEnv = isEnvFile(file.path); // real env only
    if (!envLike && !isSourceFile(file.path)) continue;

    for (const { line, text } of scanChunks(file.content)) {
      let formatHit = false;

      for (const match of text.matchAll(SB_SECRET_RE)) {
        pushSecret(
          findings,
          file,
          line,
          `A Supabase secret key (${clipName(match[0].slice(0, 10))}…, ${describeLength(match[0])}) appears in ${file.path}.`,
        );
        formatHit = true;
      }
      for (const match of text.matchAll(SBP_RE)) {
        pushSecret(
          findings,
          file,
          line,
          `A Supabase access token (${clipName(match[0].slice(0, 4))}…, ${describeLength(match[0])}) appears in ${file.path}.`,
        );
        formatHit = true;
      }

      const pem = text.match(PEM_RE);
      if (pem !== null) {
        pushSecret(
          findings,
          file,
          line,
          `A PEM private key block begins here (${clipName(pem[0])}) in ${file.path}.`,
        );
        formatHit = true;
      }

      if (envLike) {
        // A service_role JWT in an env file OR template (the source-file case is
        // KEY's). A template that accidentally holds a real token is still a leak.
        for (const token of findServiceRoleJwtLiterals(text)) {
          pushSecret(
            findings,
            file,
            line,
            `A JWT asserting role "service_role" (${describeLength(token)}) is committed in ${file.path}.`,
          );
          formatHit = true;
        }
      }

      if (realEnv && !formatHit) {
        // A secret-shaped variable NAME with a real value in a REAL env file. Skipped
        // in templates (placeholders would be noise) and when a stronger format match
        // already reported this exact line.
        const assign = text.match(ENV_ASSIGN_RE);
        if (
          assign !== null &&
          looksLikeSecretName(assign[1]) &&
          valueLooksPresent(assign[2]) &&
          !valueIsPublicByDesign(assign[2])
        ) {
          pushSecret(
            findings,
            file,
            line,
            `Environment variable "${clipName(assign[1])}" is assigned a ${describeLength(assign[2].trim())} value that looks like a secret.`,
            clipName(assign[1]),
          );
        }
      }
    }
  }

  return dedupe(findings);
};

function dedupe(input: Finding[]): Finding[] {
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const f of input) {
    const key = `${f.file}:${f.line}:${f.ruleId}:${f.object ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out;
}
