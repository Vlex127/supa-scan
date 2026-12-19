import type {
  ExtensionState,
  FunctionState,
  ParseErrorCategory,
  ParseFailure,
  ParseQuery,
  PolicyState,
  RoleRef,
  ScannedFile,
  SchemaState,
  TableState,
  ViewState,
} from "./types";
import {
  collectStringValues,
  fieldArray,
  fieldNumber,
  fieldString,
  isRecord,
  lastSegment,
  lineFromOffset,
  stringNodes,
  unwrapNode,
} from "./util";
import { isMigrationSql } from "./scope";

export interface SchemaBuild {
  state: SchemaState;
  parseFailures: ParseFailure[];
}

// Build the FINAL schema state by applying migrations in a deterministic order.
// Only schema-defining SQL feeds the state: files under `supabase/migrations/`
// (or a top-level `migrations/` dir — see scope.ts). Seed files, dumps and
// ad-hoc scripts are collected but never parsed here, so a stray `notes.sql`
// can neither pollute the schema nor fail the scan. Supabase migration
// filenames are timestamp-prefixed, so sorting by path gives application order
// without trusting the caller's array order. Tables, views and functions are
// keyed maps so a later CREATE OR REPLACE or ALTER overwrites the earlier
// definition; DROP removes them. A migration file that fails to parse is
// recorded as a parse failure and contributes nothing — the scan is incomplete.
export async function buildSchema(
  files: ScannedFile[],
  parseQuery: ParseQuery,
): Promise<SchemaBuild> {
  const sql = files
    .filter((f) => f.path.toLowerCase().endsWith(".sql") && isMigrationSql(f.path))
    .sort((a, b) => a.path.localeCompare(b.path));

  const ctx: Ctx = {
    tables: new Map(),
    views: new Map(),
    functions: new Map(),
    policies: [],
    revokedPublicFunctions: new Set(),
    extensions: [],
  };
  const parseFailures: ParseFailure[] = [];

  for (const file of sql) {
    // An empty (or whitespace-only) migration is a no-op — Postgres accepts it
    // and it cannot hide findings, so it must not fail the parse. Real projects
    // do commit empty placeholder migrations.
    if (file.content.trim() === "") continue;
    let stmts: unknown[];
    try {
      const result = await parseQuery(file.content);
      stmts = Array.isArray(result.stmts) ? result.stmts : [];
    } catch (error) {
      parseFailures.push({
        ruleId: "PARSE_FAILED",
        severity: "high",
        file: file.path,
        line: parseErrorLine(file.content, error),
        category: parseErrorCategory(error),
      });
      continue;
    }
    for (const raw of stmts) {
      if (!isRecord(raw)) continue;
      const stmt = unwrapNode(raw.stmt);
      if (!stmt) continue;
      applyStatement(ctx, stmt.kind, stmt.body, file);
    }
  }

  return {
    state: {
      tables: [...ctx.tables.values()],
      views: [...ctx.views.values()],
      functions: [...ctx.functions.values()],
      policies: ctx.policies,
      extensions: ctx.extensions,
    },
    parseFailures,
  };
}

// libpg-query throws a SqlError whose `sqlDetails` carries the original parser
// message and an absolute `cursorPosition` into the input. We use those two — and
// nothing else — to place and classify the failure. The message itself is never
// stored: Postgres interpolates the offending token (e.g. an unterminated quoted
// string echoes its contents), so surfacing it could leak attacker-controlled text
// or a credential sitting inside the broken SQL. We map it onto a closed category.
function parserMessage(error: unknown): string {
  if (error && typeof error === "object") {
    const details = (error as { sqlDetails?: { message?: unknown } }).sqlDetails;
    if (typeof details?.message === "string") return details.message;
    const message = (error as { message?: unknown }).message;
    if (typeof message === "string") return message;
  }
  return "";
}

function parseErrorLine(content: string, error: unknown): number {
  if (!error || typeof error !== "object") return 1;
  const cursor = (error as { sqlDetails?: { cursorPosition?: unknown } }).sqlDetails
    ?.cursorPosition;
  return typeof cursor === "number" ? lineFromOffset(content, cursor) : 1;
}

function parseErrorCategory(error: unknown): ParseErrorCategory {
  const message = parserMessage(error);
  if (message.startsWith("syntax error")) return "syntax_error";
  if (message.startsWith("unterminated dollar-quoted string")) return "unterminated_dollar_quote";
  if (message.startsWith("unterminated quoted string")) return "unterminated_string";
  if (message.startsWith("unterminated /* comment")) return "unterminated_comment";
  if (message.startsWith("invalid input syntax")) return "invalid_input";
  return "parse_error";
}

interface Ctx {
  tables: Map<string, TableState>;
  views: Map<string, ViewState>;
  functions: Map<string, FunctionState>;
  policies: PolicyState[];
  extensions: ExtensionState[];
  // Function identities (last name segment) whose EXECUTE was revoked from
  // PUBLIC. Tracked separately from FunctionState so a REVOKE that precedes a
  // CREATE, or a CREATE OR REPLACE (which keeps the existing ACL in Postgres),
  // still resolves correctly.
  revokedPublicFunctions: Set<string>;
}

function applyStatement(
  ctx: Ctx,
  kind: string,
  body: Record<string, unknown>,
  file: ScannedFile,
): void {
  switch (kind) {
    case "CreateStmt": {
      const rel = readRelation(body.relation);
      if (!rel || !rel.exposed) return;
      ctx.tables.set(rel.identity, {
        qualified: rel.qualified,
        rlsEnabled: false,
        file: file.path,
        line: lineFromOffset(file.content, rel.location),
      });
      return;
    }
    case "AlterTableStmt": {
      const rel = readRelation(body.relation);
      if (!rel) return;
      const objtype = fieldString(body, "objtype");
      if (objtype === "OBJECT_TABLE") {
        const table = ctx.tables.get(rel.identity);
        if (!table) return;
        for (const change of alterCmds(body)) {
          const subtype = fieldString(change, "subtype");
          if (subtype === "AT_EnableRowSecurity") table.rlsEnabled = true;
          else if (subtype === "AT_DisableRowSecurity") table.rlsEnabled = false;
          // FORCE / NO FORCE change table-owner bypass, not whether RLS is on;
          // they leave rlsEnabled as-is.
        }
      } else if (objtype === "OBJECT_VIEW") {
        const view = ctx.views.get(rel.identity);
        if (!view) return;
        for (const change of alterCmds(body)) {
          const subtype = fieldString(change, "subtype");
          if (subtype !== "AT_SetRelOptions" && subtype !== "AT_ResetRelOptions") continue;
          for (const def of defElems(fieldValue(change, "def"))) {
            if (fieldString(def, "defname") !== "security_invoker") continue;
            view.securityInvoker =
              subtype === "AT_SetRelOptions" && stringValue(fieldValue(def, "arg")) !== "false";
          }
        }
      }
      return;
    }
    case "CreatePolicyStmt": {
      const rel = readRelation(body.table);
      if (!rel || !rel.exposed) return;
      ctx.policies.push({
        name: fieldString(body, "policy_name") ?? "",
        table: rel.qualified,
        cmd: (fieldString(body, "cmd_name") ?? "all").toLowerCase(),
        roles: readRoles(body.roles),
        usingTrue: isLiteralTrue(body.qual),
        withCheckTrue: isLiteralTrue(body.with_check),
        usingUserMetadata: referencesUserMetadata(body.qual),
        withCheckUserMetadata: referencesUserMetadata(body.with_check),
        file: file.path,
        line: lineFromOffset(file.content, rel.location),
      });
      return;
    }
    case "AlterPolicyStmt": {
      const rel = readRelation(body.table);
      if (!rel) return;
      const name = fieldString(body, "policy_name") ?? "";
      const policy = ctx.policies.find(
        (p) => p.name === name && lastSegment(p.table) === rel.identity,
      );
      if (!policy) return;
      const roles = body.roles;
      if (roles !== undefined) policy.roles = readRoles(roles);
      if (body.qual !== undefined) {
        policy.usingTrue = isLiteralTrue(body.qual);
        policy.usingUserMetadata = referencesUserMetadata(body.qual);
      }
      if (body.with_check !== undefined) {
        policy.withCheckTrue = isLiteralTrue(body.with_check);
        policy.withCheckUserMetadata = referencesUserMetadata(body.with_check);
      }
      return;
    }
    case "DropStmt":
      applyDrop(ctx, body);
      return;
    case "ViewStmt": {
      const rel = readRelation(body.view);
      if (!rel || !rel.exposed) return;
      ctx.views.set(rel.identity, {
        qualified: rel.qualified,
        securityInvoker: hasSecurityInvoker(body.options),
        file: file.path,
        line: lineFromOffset(file.content, rel.location),
      });
      return;
    }
    case "CreateFunctionStmt": {
      const fn = readNameList(body.funcname);
      if (!fn || !fn.exposed) return;
      const previous = ctx.functions.get(fn.identity);
      ctx.functions.set(fn.identity, {
        qualified: fn.qualified,
        securityDefiner: hasSecurityDefiner(body.options),
        setsSearchPath: hasSetSearchPath(body.options),
        returnsTrigger: returnsTriggerType(body.returnType),
        referencesAuthCheck: AUTH_CHECK_RE.test(collectStringValues(body).join("\n")),
        // CREATE OR REPLACE keeps the existing ACL in Postgres, and a REVOKE may
        // precede this statement in replay order — either way the flag survives.
        executeRevokedFromPublic:
          previous?.executeRevokedFromPublic ?? ctx.revokedPublicFunctions.has(fn.identity),
        file: file.path,
        line: lineFromOffset(file.content, earliestOptionLocation(body.options)),
      });
      return;
    }
    case "AlterFunctionStmt": {
      if (fieldString(body, "objtype") !== "OBJECT_FUNCTION") return;
      const func = isRecord(body.func) ? body.func : undefined;
      const fn = func ? readNameList(fieldValue(func, "objname")) : null;
      if (!fn) return;
      const target = ctx.functions.get(fn.identity);
      if (!target) return;
      for (const def of defElems(body.actions)) {
        const defname = fieldString(def, "defname");
        if (defname === "set") {
          const set = unwrapNode(fieldValue(def, "arg"));
          if (set?.kind === "VariableSetStmt" && fieldString(set.body, "name") === "search_path") {
            target.setsSearchPath = true;
          }
        } else if (defname === "security") {
          const value = unwrapNode(fieldValue(def, "arg"));
          if (value?.kind === "Boolean") target.securityDefiner = value.body.boolval === true;
        }
      }
      return;
    }
    case "GrantStmt": {
      applyGrant(ctx, body);
      return;
    }
    case "CreateExtensionStmt": {
      const name = fieldString(body, "extname");
      if (!name) return;
      // No SCHEMA option means the session's current schema — `public` on a
      // default Supabase project (a project-wide `SET search_path` could change
      // that; we approximate with public, matching what the advisor lints).
      let schema = "public";
      for (const def of defElems(body.options)) {
        if (fieldString(def, "defname") === "schema") {
          schema = stringValue(fieldValue(def, "arg")) ?? schema;
        }
      }
      ctx.extensions = ctx.extensions.filter((e) => e.name !== name);
      ctx.extensions.push({
        name,
        schema: schema.toLowerCase(),
        file: file.path,
        line: lineFromOffset(file.content, fieldNumber(body, "location") ?? 0),
      });
      return;
    }
    case "AlterObjectSchemaStmt": {
      if (fieldString(body, "objectType") !== "OBJECT_EXTENSION") return;
      const object = unwrapNode(body.object);
      const name = object?.kind === "String" ? fieldString(object.body, "sval") : undefined;
      const newschema = fieldString(body, "newschema");
      if (!name || !newschema) return;
      const ext = ctx.extensions.find((e) => e.name === name);
      if (ext) ext.schema = newschema.toLowerCase();
      return;
    }
    default:
      return;
  }
}

// Postgres grants EXECUTE on new functions to PUBLIC, and both `anon` and
// `authenticated` inherit it — so a SECURITY DEFINER function is RPC-callable
// by anyone unless EXECUTE is revoked from PUBLIC specifically. Revoking from
// `anon` alone changes nothing (the PUBLIC grant still reaches it). We therefore
// track only PUBLIC revokes; GRANTs never widen exposure beyond the default.
function applyGrant(ctx: Ctx, body: Record<string, unknown>): void {
  if (fieldString(body, "objtype") !== "OBJECT_FUNCTION") return;
  if (body.is_grant === true) return; // REVOKE only; is_grant is absent when false
  const privileges = fieldArray(body, "privileges");
  const closesExecute =
    privileges.length === 0 ||
    privileges.some((item) => {
      const priv = unwrapNode(item);
      if (priv?.kind !== "AccessPriv") return false;
      const name = fieldString(priv.body, "priv_name");
      return name === "execute" || name === "all";
    });
  if (!closesExecute) return;
  const hitsPublic = fieldArray(body, "grantees").some((item) => {
    const spec = unwrapNode(item);
    return (
      spec?.kind === "RoleSpec" &&
      fieldString(spec.body, "roletype") === "ROLESPEC_PUBLIC"
    );
  });
  if (!hitsPublic) return;
  for (const object of fieldArray(body, "objects")) {
    const withArgs = unwrapNode(object);
    if (withArgs?.kind !== "ObjectWithArgs") continue;
    const fn = readNameList(fieldArray(withArgs.body, "objname"));
    if (!fn || !fn.exposed) continue;
    ctx.revokedPublicFunctions.add(fn.identity);
    const target = ctx.functions.get(fn.identity);
    if (target) target.executeRevokedFromPublic = true;
  }
}

function applyDrop(ctx: Ctx, body: Record<string, unknown>): void {
  const removeType = fieldString(body, "removeType");
  // DROP EXTENSION names are bare String nodes, not the List-of-String shape
  // relation drops use — handle them before the generic path loop.
  if (removeType === "OBJECT_EXTENSION") {
    for (const object of fieldArray(body, "objects")) {
      const node = unwrapNode(object);
      const name = node?.kind === "String" ? fieldString(node.body, "sval") : undefined;
      if (name) ctx.extensions = ctx.extensions.filter((e) => e.name !== name);
    }
    return;
  }
  for (const object of fieldArray(body, "objects")) {
    const list = unwrapNode(object);
    if (!list || list.kind !== "List") continue;
    const path = stringNodes(fieldArray(list.body, "items"));
    if (path.length === 0) continue;
    const name = path[path.length - 1];
    if (removeType === "OBJECT_TABLE") ctx.tables.delete(name);
    else if (removeType === "OBJECT_VIEW") ctx.views.delete(name);
    else if (removeType === "OBJECT_FUNCTION") {
      ctx.functions.delete(name);
      // DROP resets the function's ACL — a later CREATE starts from PUBLIC EXECUTE.
      ctx.revokedPublicFunctions.delete(name);
    }
    else if (removeType === "OBJECT_POLICY" && path.length >= 2) {
      const tableName = path[path.length - 2];
      ctx.policies = ctx.policies.filter(
        (p) => !(p.name === name && lastSegment(p.table) === tableName),
      );
    }
  }
}

// Reused helpers -------------------------------------------------------------

interface RelationRef {
  qualified: string;
  identity: string; // parser-normalized relation name (case already folded)
  exposed: boolean;
  location: number;
}

function readRelation(node: unknown): RelationRef | null {
  const wrapped = unwrapNode(node);
  const source = wrapped && wrapped.kind === "RangeVar" ? wrapped.body : isRecord(node) ? node : null;
  if (!source) return null;
  const name = fieldString(source, "relname");
  if (!name) return null;
  const schema = fieldString(source, "schemaname");
  const persistence = fieldString(source, "relpersistence");
  return {
    qualified: schema ? `${schema}.${name}` : name,
    identity: name,
    exposed: (schema === undefined || schema === "public") && persistence !== "t",
    location: fieldNumber(source, "location") ?? 0,
  };
}

interface NameRef {
  qualified: string;
  identity: string;
  exposed: boolean;
}

// Read a dotted name from a list of { String } nodes: [schema, name] or [name].
function readNameList(nodes: unknown): NameRef | null {
  const parts = Array.isArray(nodes) ? stringNodes(nodes) : [];
  if (parts.length === 0) return null;
  const name = parts[parts.length - 1];
  const schema = parts.length > 1 ? parts[parts.length - 2] : undefined;
  return {
    qualified: schema ? `${schema}.${name}` : name,
    identity: name,
    exposed: schema === undefined || schema === "public",
  };
}

function fieldValue(node: Record<string, unknown>, key: string): unknown {
  return node[key];
}

function stringValue(node: unknown): string | undefined {
  const wrapped = unwrapNode(node);
  if (wrapped?.kind === "String") return fieldString(wrapped.body, "sval");
  return undefined;
}

function alterCmds(body: Record<string, unknown>): Record<string, unknown>[] {
  const out: Record<string, unknown>[] = [];
  for (const item of fieldArray(body, "cmds")) {
    const cmd = unwrapNode(item);
    if (cmd?.kind === "AlterTableCmd") out.push(cmd.body);
  }
  return out;
}

// defElems accepts either a raw array of { DefElem } nodes (function options,
// actions) or a single { List: { items } } wrapper (a rel-option `def`).
function defElems(nodes: unknown): Record<string, unknown>[] {
  const list: unknown[] = Array.isArray(nodes)
    ? nodes
    : (() => {
        const wrapped = unwrapNode(nodes);
        return wrapped?.kind === "List" ? fieldArray(wrapped.body, "items") : [];
      })();
  const out: Record<string, unknown>[] = [];
  for (const item of list) {
    const def = unwrapNode(item);
    if (def?.kind === "DefElem") out.push(def.body);
  }
  return out;
}

function readRoles(nodes: unknown): RoleRef[] {
  const out: RoleRef[] = [];
  for (const item of Array.isArray(nodes) ? nodes : []) {
    const spec = unwrapNode(item);
    if (!spec || spec.kind !== "RoleSpec") continue;
    out.push({
      roletype: fieldString(spec.body, "roletype") ?? "",
      rolename: fieldString(spec.body, "rolename"),
    });
  }
  return out;
}

function isLiteralTrue(node: unknown): boolean {
  const constNode = unwrapNode(node);
  if (!constNode || constNode.kind !== "A_Const") return false;
  const bool = constNode.body.boolval;
  return isRecord(bool) && bool.boolval === true;
}

function hasSecurityInvoker(nodes: unknown): boolean {
  for (const def of defElems(nodes)) {
    if (fieldString(def, "defname") !== "security_invoker") continue;
    return stringValue(fieldValue(def, "arg")) !== "false";
  }
  return false;
}

function hasSecurityDefiner(nodes: unknown): boolean {
  for (const def of defElems(nodes)) {
    if (fieldString(def, "defname") !== "security") continue;
    const arg = unwrapNode(fieldValue(def, "arg"));
    return arg?.kind === "Boolean" && arg.body.boolval === true;
  }
  return false;
}

function hasSetSearchPath(nodes: unknown): boolean {
  for (const def of defElems(nodes)) {
    if (fieldString(def, "defname") !== "set") continue;
    const set = unwrapNode(fieldValue(def, "arg"));
    if (set?.kind === "VariableSetStmt" && fieldString(set.body, "name") === "search_path") {
      return true;
    }
  }
  return false;
}

function earliestOptionLocation(nodes: unknown): number {
  let min = Number.POSITIVE_INFINITY;
  for (const def of defElems(nodes)) {
    const loc = fieldNumber(def, "location");
    if (loc !== undefined && loc < min) min = loc;
  }
  return Number.isFinite(min) ? min : 0;
}

// The three names a policy must never treat as authorization inputs: they live
// in the caller's own JWT (user_metadata) or on auth.users.raw_user_meta_data,
// both of which `supabase.auth.updateUser()` lets the user rewrite. app_metadata
// is deliberately absent — only the server can write it.
const USER_METADATA_NAMES = new Set([
  "user_metadata",
  "raw_user_meta_data",
  "raw_user_metadata",
]);

function referencesUserMetadata(node: unknown): boolean {
  return collectStringValues(node).some((s) => USER_METADATA_NAMES.has(s.toLowerCase()));
}

// RETURNS TRIGGER / EVENT_TRIGGER functions are invoked by the engine, never
// through PostgREST /rpc, so they are out of scope for the anonymous-call rule.
function returnsTriggerType(node: unknown): boolean {
  if (!isRecord(node)) return false;
  const names = stringNodes(fieldArray(node, "names"));
  const last = names[names.length - 1];
  return last !== undefined && /^(trigger|event_trigger)$/i.test(last);
}

// Caller-verification signals inside a function body. The body arrives as a
// string literal (`AS $$…$$`), so — like the competing linters — this is a text
// scan, but over the parser-extracted body rather than raw SQL, so comments and
// string escapes in the surrounding statement cannot confuse it.
const AUTH_CHECK_RE =
  /\bauth\s*\.\s*(?:uid|jwt|role)\s*\(|current_setting\s*\(\s*'request\.jwt|\bcurrent_user\b|\bsession_user\b|\braise\s+exception\b/i;
