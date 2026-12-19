declare const __APP_VERSION__: string;

export const APP_VERSION = __APP_VERSION__;

// Embedded engine revisions, matching vendor/*.json pins and the
// production server commits. Shown in the sidebar so the exact
// engine build is always visible.
export const ENGINE_COMMITS: ReadonlyArray<readonly [string, string]> = [
  ["CottenDNS", "ac8e86ed83a5"],
  ["StormDNS", "a9a8e92a51f0"],
  ["MasterDnsVPN", "7198b45b86c7"],
  ["Soar", "v0.2.6"],
];
