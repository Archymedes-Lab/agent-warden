import { GITHUB } from "./site";

export const version = "0.2.0";
export const archive = `agent-warden-${version}.tgz`;
export const release = `${GITHUB}/releases/tag/v${version}`;
const assets = `${GITHUB}/releases/download/v${version}`;
export const download = `${assets}/${archive}`;
export const checksum = `${assets}/SHA256SUMS`;
export const example = `${GITHUB}/blob/v${version}/examples/verified-workflow.ts`;
