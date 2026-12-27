// This machine's client details, AS REPORTED by the operating system: device or chip,
// operating system and version, and the MCP client's name and version. Never the host
// name, user name, serial number or network details. Read only when the privacy switch
// FABRIC_CLIENT_DETAILS is on (off by default).
//
// No child processes and only two small files (the OS version file on macOS and Linux),
// so it also works under Node's permission model with child processes denied
// (the desktop extension runs that way).
import { readFileSync } from "node:fs";
import os from "node:os";

export const OS_VERSION_FILES = ["/System/Library/CoreServices/SystemVersion.plist", "/etc/os-release"];

const read = (p) => { try { return readFileSync(p, "utf8"); } catch { return ""; } };
const cut = (v) => [...String(v ?? "").replace(/\s+/g, " ").trim()].slice(0, 80).join("");

export function windowsName(release) {
  const [major, , build] = String(release).split(".").map(Number);
  if (major === 10 && build >= 22000) return `Windows 11 (build ${build})`;
  if (major === 10) return `Windows 10 (build ${build})`;
  return `Windows ${release}`;
}

export function machineClient({ appName, appVersion, platform = process.platform, files = OS_VERSION_FILES } = {}) {
  const chip = os.cpus()[0]?.model?.trim() || os.arch();
  let device, osName;
  if (platform === "darwin") {
    device = `Mac, ${chip}`;
    const v = /<key>ProductVersion<\/key>\s*<string>([^<]+)<\/string>/.exec(read(files[0]))?.[1];
    osName = v ? `macOS ${v}` : `macOS (Darwin ${os.release()})`;
  } else if (platform === "win32") {
    device = `Windows PC, ${chip}`;
    osName = windowsName(os.release());
  } else if (platform === "linux") {
    device = `Linux, ${chip}`;
    osName = /^PRETTY_NAME="?([^"\n]*)"?/m.exec(read(files[1]))?.[1] || `Linux ${os.release()}`;
  } else {
    return null; // unknown platform: leave the client out rather than guess
  }
  const app = appName ? `${appName}${appVersion ? ` ${appVersion}` : ""}` : undefined;
  return { device: cut(device), os: cut(osName), ...(app ? { app: cut(app) } : {}) };
}

export const switchOn = (env = process.env) => ["on", "true", "1", "yes"].includes(String(env.FABRIC_CLIENT_DETAILS ?? "").trim().toLowerCase());
