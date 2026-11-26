// allow: SIZE_OK - ~200 of the pure lines are the embedded C# ACL verifier payload, not TypeScript logic.
import { spawnSync } from "node:child_process";
import { chmodSync, lstatSync, mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { Problem } from "./contracts.js";

/**
 * Files that hold review state or secrets. Every listed file that already
 * exists must be private to the current user; SQLite files also cover their
 * `-journal` / `-wal` / `-shm` sidecars.
 */
export const DEFAULT_SENSITIVE_FILES: readonly string[] = [
  "probe.sqlite",
  "bridge.secret",
  "mcp.secret",
  "bridge.json",
];

const WINDOWS_REASONS = ["unsafe_state_permissions", "state_symlink", "state_hardlink"] as const;

type WindowsReason = (typeof WINDOWS_REASONS)[number] | "Windows_ACL_NOT_VERIFIED";

const REASON_MESSAGES: Readonly<Record<WindowsReason, string>> = {
  unsafe_state_permissions: "state directory or sensitive file is accessible to another principal",
  state_symlink: "state path is a symbolic link",
  state_hardlink: "sensitive file has more than one hard link",
  Windows_ACL_NOT_VERIFIED: "Windows ACL could not be verified",
};

// Windows PowerShell supplies .NET Framework plus native handle-based ACL reads.
// Paths and file names arrive base64-encoded and are data, never PowerShell or
// C# source.
const nativeVerifier = String.raw`
using System;
using System.IO;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

public static class DotsPrivateState {
  [StructLayout(LayoutKind.Sequential)]
  struct FileInfo {
    public uint Attributes;
    public System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
    public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
  }
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
  static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInfo info);
  [DllImport("advapi32.dll")]
  static extern uint GetSecurityInfo(SafeFileHandle handle, uint type, uint fields, out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
  [DllImport("advapi32.dll")]
  static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
  [DllImport("kernel32.dll")]
  static extern IntPtr LocalFree(IntPtr memory);

  static void Refuse(string reason) { throw new InvalidOperationException(reason); }
  static RawSecurityDescriptor Security(SafeFileHandle handle) {
    IntPtr owner, group, dacl, sacl, descriptor;
    if(GetSecurityInfo(handle, 1, 5, out owner, out group, out dacl, out sacl, out descriptor)!=0)
      throw new InvalidOperationException("Windows_ACL_NOT_VERIFIED");
    try {
      uint size=GetSecurityDescriptorLength(descriptor);
      if(size==0 || size>65536) Refuse("Windows_ACL_NOT_VERIFIED");
      byte[] bytes=new byte[size]; Marshal.Copy(descriptor, bytes, 0, bytes.Length);
      return new RawSecurityDescriptor(bytes, 0);
    } finally { LocalFree(descriptor); }
  }
  static void CheckAcl(SafeFileHandle handle, SecurityIdentifier user, bool privateObject, bool directory) {
    var sd=Security(handle);
    if(sd.DiscretionaryAcl==null || sd.DiscretionaryAcl.Count==0 || sd.Owner==null)
      Refuse("unsafe_state_permissions");
    if(privateObject && !sd.Owner.Equals(user)) Refuse("unsafe_state_permissions");
    if(!privateObject && !sd.Owner.Equals(user) && sd.Owner.Value!="S-1-5-18" &&
      sd.Owner.Value!="S-1-5-32-544" && sd.Owner.Value!="S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
      Refuse("unsafe_state_permissions");
    if(privateObject && directory && (sd.ControlFlags & ControlFlags.DiscretionaryAclProtected)==0)
      Refuse("unsafe_state_permissions");
    int ownerRights=0;
    int inheritedFileOwnerRights=0;
    foreach(GenericAce entry in sd.DiscretionaryAcl) {
      CommonAce ace=entry as CommonAce;
      if(ace==null || ace.IsCallback || ace.AceQualifier!=AceQualifier.AccessAllowed)
        Refuse("unsafe_state_permissions");
      bool own=ace.SecurityIdentifier.Equals(user);
      bool system=ace.SecurityIdentifier.Value=="S-1-5-18";
      if(privateObject) {
        if(!own && !system) Refuse("unsafe_state_permissions");
        if(own && (ace.AceFlags & AceFlags.InheritOnly)==0) ownerRights |= ace.AccessMask;
        if(own && (ace.AceFlags & AceFlags.ObjectInherit)!=0) inheritedFileOwnerRights |= ace.AccessMask;
      } else {
        // Ancestors may be shared, but another ordinary principal must not be
        // able to replace a checked child or rewrite its ancestor ACL.
        bool admin=ace.SecurityIdentifier.Value=="S-1-5-32-544";
        if(!own && !system && !admin && (ace.AceFlags & AceFlags.InheritOnly)==0 &&
          (ace.AccessMask & 0x500D0040)!=0) Refuse("unsafe_state_permissions");
      }
    }
    if(privateObject && (ownerRights & (int)FileSystemRights.FullControl)!=(int)FileSystemRights.FullControl)
      Refuse("unsafe_state_permissions");
    if(privateObject && directory &&
      (inheritedFileOwnerRights & (int)FileSystemRights.FullControl)!=(int)FileSystemRights.FullControl)
      Refuse("unsafe_state_permissions");
  }
  static SafeFileHandle Open(string path, bool directory) {
    // No DELETE sharing: retain ancestors until verification/creation ends.
    var handle=CreateFile(path, 0x20080, 3, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
    if(handle.IsInvalid) { handle.Dispose(); Refuse("Windows_ACL_NOT_VERIFIED"); }
    try {
      FileInfo info;
      if(!GetFileInformationByHandle(handle, out info)) Refuse("Windows_ACL_NOT_VERIFIED");
      if((info.Attributes & 0x400)!=0) Refuse("state_symlink");
      if(((info.Attributes & 0x10)!=0)!=directory) Refuse("unsafe_state_permissions");
      if(!directory && info.Links!=1) Refuse("state_hardlink");
      return handle;
    } catch { handle.Dispose(); throw; }
  }
  static bool Missing(string path) {
    try { File.GetAttributes(path); return false; }
    catch(FileNotFoundException) { return true; }
    catch(DirectoryNotFoundException) { return true; }
  }
  static DirectorySecurity DirectoryAcl(SecurityIdentifier user) {
    var acl=new DirectorySecurity(); acl.SetOwner(user); acl.SetAccessRuleProtection(true, false);
    foreach(var sid in new[]{user,new SecurityIdentifier("S-1-5-18")})
      acl.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,
        InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
    return acl;
  }
  public static void Verify(string path, string filesJoined) {
    string full=Path.GetFullPath(path), root=Path.GetPathRoot(full);
    if(root.Length!=3 || root[1]!=':' || new DriveInfo(root).DriveFormat!="NTFS")
      Refuse("Windows_ACL_NOT_VERIFIED");
    string[] parts=full.Substring(root.Length).Split(Path.DirectorySeparatorChar);
    if(parts.Length==0) Refuse("unsafe_state_permissions");
    foreach(string part in parts) {
      if(part.Length==0 || part.EndsWith(".") || part.EndsWith(" ") || part.IndexOf(':')>=0 ||
        System.Text.RegularExpressions.Regex.IsMatch(part,@"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])($|\.)",System.Text.RegularExpressions.RegexOptions.IgnoreCase))
        Refuse("unsafe_state_permissions");
    }
    string[] names=filesJoined.Split(new[]{'\n'}, StringSplitOptions.RemoveEmptyEntries);
    foreach(string name in names) {
      if(name=="." || name==".." || name.IndexOf(':')>=0 || name.IndexOf('\\')>=0 || name.IndexOf('/')>=0)
        Refuse("unsafe_state_permissions");
    }
    using(var identity=WindowsIdentity.GetCurrent()) {
      var user=identity.User;
      if(user==null) Refuse("Windows_ACL_NOT_VERIFIED");
      var handles=new List<SafeFileHandle>();
      try {
        string current=root;
        var rootHandle=Open(root,true); handles.Add(rootHandle); CheckAcl(rootHandle,user,false,true);
        foreach(string part in parts) {
          current=Path.Combine(current,part);
          if(Missing(current)) Directory.CreateDirectory(current,DirectoryAcl(user));
          var handle=Open(current,true); handles.Add(handle);
          CheckAcl(handle,user,current==full,true);
        }
        // Existing sensitive artifacts are checked before anything is written.
        foreach(string name in names) {
          string[] artifacts=name.EndsWith(".sqlite", StringComparison.OrdinalIgnoreCase)
            ? new[]{name,name+"-journal",name+"-wal",name+"-shm"}
            : new[]{name};
          foreach(string artifact in artifacts) {
            string file=Path.Combine(full,artifact);
            if(Missing(file)) continue;
            var handle=Open(file,false); handles.Add(handle); CheckAcl(handle,user,true,false);
          }
        }
      } finally { foreach(var handle in handles) handle.Dispose(); }
    }
  }
}
`;

function encode(value: string): string {
  return Buffer.from(value, "utf8").toString("base64");
}

function windowsPrivateState(directory: string, sensitiveFiles: readonly string[]): string {
  const script = `$ErrorActionPreference='Stop'
try {
  Add-Type -TypeDefinition @'
${nativeVerifier}
'@
  $path=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${encode(directory)}'))
  $files=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${encode(sensitiveFiles.join("\n"))}'))
  [DotsPrivateState]::Verify($path,$files)
  [Console]::Out.Write('ACL_VERIFIED')
} catch {
  $reason='Windows_ACL_NOT_VERIFIED'
  foreach($candidate in @('${WINDOWS_REASONS.join("','")}')) {
    if($_.Exception.ToString().Contains($candidate)) { $reason=$candidate; break }
  }
  [Console]::Out.Write($reason)
  exit 1
}`;
  const executable = join(process.env["SystemRoot"] ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const result = spawnSync(
    executable,
    ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(script, "utf16le").toString("base64")],
    { encoding: "utf8", windowsHide: true, timeout: 15000, maxBuffer: 4096 },
  );
  if (result.error !== undefined || result.status !== 0 || result.stdout !== "ACL_VERIFIED") {
    const reason = windowsReason(result.stdout);
    throw new Problem(503, reason, REASON_MESSAGES[reason]);
  }
  return directory;
}

function windowsReason(output: string): WindowsReason {
  for (const reason of WINDOWS_REASONS) {
    if (output.includes(reason)) return reason;
  }
  return "Windows_ACL_NOT_VERIFIED";
}

function posixPrivateState(directory: string, sensitiveFiles: readonly string[]): string {
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const directoryStats = lstatSync(directory);
  if (directoryStats.isSymbolicLink()) {
    throw new Problem(503, "state_symlink", REASON_MESSAGES.state_symlink);
  }
  if (!directoryStats.isDirectory() || (directoryStats.mode & 0o077) !== 0) {
    throw new Problem(503, "unsafe_state_permissions", REASON_MESSAGES.unsafe_state_permissions);
  }
  for (const name of sensitiveFiles) {
    for (const artifact of sqliteArtifacts(name)) {
      const file = join(directory, artifact);
      let stats;
      try {
        stats = lstatSync(file);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") continue;
        throw error;
      }
      assertPrivateArtifact(artifact, stats);
      assertPrivateMode(artifact, stats);
    }
  }
  return directory;
}

function sqliteArtifacts(name: string): readonly string[] {
  return name.toLowerCase().endsWith(".sqlite")
    ? [name, `${name}-journal`, `${name}-wal`, `${name}-shm`]
    : [name];
}

interface PrivateFileStats {
  readonly mode: number;
  readonly nlink: number;
  readonly isFile: () => boolean;
  readonly isSymbolicLink: () => boolean;
}

/** Filesystem seam so the POSIX mode policy is unit-testable on any host. */
export interface PrivateFileOps {
  readonly lstat: (path: string) => PrivateFileStats;
  readonly chmod: (path: string, mode: number) => void;
}

export interface PrivateDatabaseOptions {
  readonly platform?: NodeJS.Platform;
  readonly ops?: PrivateFileOps;
}

const NODE_FILE_OPS: PrivateFileOps = {
  lstat: (path) => lstatSync(path),
  chmod: (path, mode) => chmodSync(path, mode),
};

function assertPrivateArtifact(artifact: string, stats: PrivateFileStats): void {
  if (stats.isSymbolicLink()) throw new Problem(503, "state_symlink", `${REASON_MESSAGES.state_symlink}: ${artifact}`);
  if (stats.nlink > 1) throw new Problem(503, "state_hardlink", `${REASON_MESSAGES.state_hardlink}: ${artifact}`);
  if (!stats.isFile()) {
    throw new Problem(503, "unsafe_state_permissions", `${REASON_MESSAGES.unsafe_state_permissions}: ${artifact}`);
  }
}

function assertPrivateMode(artifact: string, stats: PrivateFileStats): void {
  if ((stats.mode & 0o077) !== 0) {
    throw new Problem(503, "unsafe_state_permissions", `${REASON_MESSAGES.unsafe_state_permissions}: ${artifact}`);
  }
}

/**
 * Tighten the SQLite database and its sidecars to owner-only mode right after
 * SQLite creates them. SQLite creates `probe.sqlite` with the process umask
 * (typically 0644), which the next `privateState` call would refuse; this
 * closes that gap by chmodding and re-verifying 0600 before any caller sees
 * the file. Missing sidecars (DELETE journal mode normally removes them) are
 * skipped. Windows is a documented no-op: the protected directory DACL is
 * verified before the open, and POSIX mode bits do not express owner-only
 * access there.
 */
export function enforcePrivateDatabase(
  directory: string,
  databaseName: string,
  options: PrivateDatabaseOptions = {},
): void {
  assertSensitiveFiles([databaseName]);
  if ((options.platform ?? process.platform) === "win32") return;
  const ops = options.ops ?? NODE_FILE_OPS;
  for (const artifact of sqliteArtifacts(databaseName)) {
    const file = join(directory, artifact);
    let stats: PrivateFileStats;
    try {
      stats = ops.lstat(file);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") continue;
      throw error;
    }
    assertPrivateArtifact(artifact, stats);
    if ((stats.mode & 0o077) === 0) continue;
    try {
      ops.chmod(file, 0o600);
    } catch (error) {
      throw new Problem(503, "unsafe_state_permissions", `${REASON_MESSAGES.unsafe_state_permissions}: ${artifact}`, {
        cause: error,
      });
    }
    const verified = ops.lstat(file);
    assertPrivateArtifact(artifact, verified);
    assertPrivateMode(artifact, verified);
  }
}

function assertSensitiveFiles(sensitiveFiles: readonly string[]): void {
  for (const name of sensitiveFiles) {
    if (
      name.length === 0 ||
      name === "." ||
      name === ".." ||
      name.includes("/") ||
      name.includes("\\") ||
      name.includes(":")
    ) {
      throw new Problem(400, "invalid_sensitive_file", `sensitive file must be a plain file name: ${name}`);
    }
  }
}

/**
 * Verify that `directory` is private (owner-only) and that every listed
 * sensitive file present inside it is private too. Missing directories are
 * created with a private ACL/mode; missing files are skipped because their
 * creator owns their initial permissions.
 *
 * Throws `Problem(503, "unsafe_state_permissions" | "state_symlink" |
 * "state_hardlink" | "Windows_ACL_NOT_VERIFIED")` when the state cannot be
 * trusted. Returns the resolved directory path.
 */
export function privateState(
  directory: string,
  sensitiveFiles: readonly string[] = DEFAULT_SENSITIVE_FILES,
): string {
  if (typeof directory !== "string" || directory.trim().length === 0) {
    throw new Problem(400, "invalid_state_dir", "state directory must be a non-empty path");
  }
  const full = resolve(directory);
  assertSensitiveFiles(sensitiveFiles);
  return process.platform === "win32"
    ? windowsPrivateState(full, sensitiveFiles)
    : posixPrivateState(full, sensitiveFiles);
}
