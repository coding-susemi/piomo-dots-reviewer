import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, linkSync, mkdirSync, readFileSync, rmdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

import { Problem } from "../src/contracts.js";
import { Store } from "../src/store.js";

const windows = process.platform === "win32";
const CLOCK = { now: () => 1_700_000_000_000 };
const TEST_ROOT = fileURLToPath(new URL("../../.test-tmp", import.meta.url));
const roots: string[] = [];
let cleaned = false;

function errorCode(error: unknown): string | undefined {
  if (error instanceof Error && "code" in error) {
    const code: unknown = Reflect.get(error, "code");
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

function cleanup(): void {
  if (cleaned) return;
  cleaned = true;
  for (const root of roots) rmSync(root, { recursive: true, force: true });
  try {
    rmdirSync(TEST_ROOT);
  } catch (error) {
    const code = errorCode(error);
    if (code !== "ENOENT" && code !== "ENOTEMPTY") throw error;
  }
}

after(cleanup);
process.once("exit", cleanup);

function newRoot(): string {
  const root = join(TEST_ROOT, `acl-${randomUUID()}`);
  roots.push(root);
  return root;
}

function stateDir(): string {
  return join(newRoot(), "state");
}

function powerShell(path: string, action: string): string {
  const encodedPath = Buffer.from(path, "utf8").toString("base64");
  const script = `$ErrorActionPreference='Stop'; $p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${encodedPath}')); ${action}`;
  const result = spawnSync(
    join(process.env["SystemRoot"] ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
    ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(script, "utf16le").toString("base64")],
    { encoding: "utf8", windowsHide: true, timeout: 15000 },
  );
  assert.equal(result.status, 0, result.stderr);
  return result.stdout.trim();
}

function aclSddl(path: string): string {
  return powerShell(path, "(Get-Acl -LiteralPath $p).Sddl");
}

function grantEveryone(path: string, inherited = false): void {
  powerShell(
    path,
    `$item=Get-Item -LiteralPath $p; $acl=$item.GetAccessControl([Security.AccessControl.AccessControlSections]::Access); $sid=[Security.Principal.SecurityIdentifier]::new('S-1-1-0');
     $rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,'Read', '${inherited ? "ContainerInherit,ObjectInherit" : "None"}','None','Allow');
     $acl.AddAccessRule($rule); $item.SetAccessControl($acl)`,
  );
}

function setFixtureFileInheritance(path: string): void {
  powerShell(
    path,
    `$acl=[Security.AccessControl.DirectorySecurity]::new(); $acl.SetAccessRuleProtection($true,$false);
     $user=[Security.Principal.WindowsIdentity]::GetCurrent().User; $system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18');
     foreach($sid in @($user,$system)) {
       $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','None','None','Allow'));
       $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ObjectInherit','InheritOnly','Allow'));
     }; [IO.Directory]::SetAccessControl($p,$acl)`,
  );
}

function expectProblemCode(run: () => unknown, code: string): void {
  assert.throws(run, (error: unknown) => {
    assert.ok(error instanceof Problem, `expected Problem, received ${String(error)}`);
    assert.equal(error.code, code);
    return true;
  });
}

test("compiled sibling suites are present so a vanished file cannot pass green", () => {
  const compiledDir = dirname(fileURLToPath(import.meta.url));
  for (const name of ["contracts.test.js", "store.test.js", "windows-acl.test.js"]) {
    assert.equal(existsSync(join(compiledDir, name)), true, `${name} missing from ${compiledDir}`);
  }
});

for (const name of ["bridge.secret", "mcp.secret"] as const) {
  test(`Windows refuses a world-readable ${name} without repairing ACLs`, { skip: !windows }, () => {
    const directory = stateDir();
    new Store(directory, { clock: CLOCK }).close();
    const secret = join(directory, name);
    writeFileSync(secret, "fixture-only\n");
    grantEveryone(secret);
    const beforeAcl = aclSddl(secret);
    const database = join(directory, "probe.sqlite");
    const beforeDatabase = readFileSync(database);

    expectProblemCode(() => new Store(directory, { clock: CLOCK }), "unsafe_state_permissions");
    assert.equal(aclSddl(secret), beforeAcl);
    assert.deepEqual(readFileSync(database), beforeDatabase);
  });
}

test("Windows refuses a world-readable state directory without writing data", { skip: !windows }, () => {
  const directory = stateDir();
  new Store(directory, { clock: CLOCK }).close();
  grantEveryone(directory);
  const before = aclSddl(directory);
  const database = join(directory, "probe.sqlite");
  const beforeDatabase = readFileSync(database);

  expectProblemCode(() => new Store(directory, { clock: CLOCK }), "unsafe_state_permissions");
  assert.equal(aclSddl(directory), before);
  assert.deepEqual(readFileSync(database), beforeDatabase);
});

test("Windows journal inherits private file rights during a real transaction", { skip: !windows }, () => {
  const directory = stateDir();
  new Store(directory, { clock: CLOCK }).close();
  setFixtureFileInheritance(directory);
  new Store(directory, { clock: CLOCK }).close();

  const database = join(directory, "probe.sqlite");
  const journal = `${database}-journal`;
  const db = new DatabaseSync(database);
  try {
    db.exec(
      "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; BEGIN IMMEDIATE; INSERT INTO bridge_meta(key,value,updated_at) VALUES('acl_fixture','fixture',1);",
    );
    assert.equal(existsSync(journal), true);
    const result = powerShell(
      journal,
      `$acl=Get-Acl -LiteralPath $p; $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User;
       if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $sid.Value){throw 'owner'};
       $ownerRights=0; $ownerInherited=$false; $rules=$acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]);
       if($rules.Count -eq 0){throw 'empty_dacl'};
       foreach($r in $rules){
         if($r.IdentityReference.Value -notin @($sid.Value,'S-1-5-18') -or $r.AccessControlType -ne 'Allow'){throw 'excessive'};
         if($r.IdentityReference.Value -eq $sid.Value){$ownerRights=$ownerRights -bor [int]$r.FileSystemRights; if($r.IsInherited){$ownerInherited=$true}}
       };
       $required=[int][Security.AccessControl.FileSystemRights]::FullControl;
       if(($ownerRights -band $required) -ne $required -or -not $ownerInherited){throw 'file_inheritance'};
       'PRIVATE_INHERITED_JOURNAL'`,
    );
    assert.equal(result, "PRIVATE_INHERITED_JOURNAL");
    assert.equal(db.prepare("SELECT count(*) AS count FROM bridge_meta WHERE key='acl_fixture'").get()?.["count"], 1);
    db.exec("ROLLBACK");
    assert.equal(existsSync(journal), false);
  } finally {
    db.close();
  }
});

test("Windows refuses state under a world-readable ancestor before creating the database", { skip: !windows }, () => {
  const root = newRoot();
  mkdirSync(root, { recursive: true });
  grantEveryone(root, true);
  const directory = join(root, "state");
  mkdirSync(directory);

  expectProblemCode(() => new Store(directory, { clock: CLOCK }), "unsafe_state_permissions");
  assert.equal(existsSync(join(directory, "probe.sqlite")), false);
});

test("Windows refuses a database with an extra hard link", { skip: !windows }, () => {
  const root = newRoot();
  const directory = join(root, "state");
  new Store(directory, { clock: CLOCK }).close();
  linkSync(join(directory, "probe.sqlite"), join(root, "alias.sqlite"));

  expectProblemCode(() => new Store(directory, { clock: CLOCK }), "state_hardlink");
});
