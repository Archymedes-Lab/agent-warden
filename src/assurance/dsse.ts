import { createPrivateKey, createPublicKey, generateKeyPairSync, type KeyObject, sign as edSign, verify as edVerify } from "node:crypto";
import { canon, sha256 } from "./canon.ts";

/** DSSE envelope (github.com/secure-systems-lab/dsse): the signature covers the payload type and the exact bytes. */
export interface Envelope { payloadType: string; payload: string; signatures: { keyid: string; sig: string }[] }

export const AUTHORITY_TYPE = "application/vnd.archymedes.authority.v1+json";
export const LEDGER_TYPE = "application/vnd.archymedes.ledger.v1+json";
export const MANIFEST_TYPE = "application/vnd.in-toto+json";

/** Authority keys approve; gate keys record. No key may do both. */
export type Role = "authority" | "gate";
export interface TrustedKey { keyid: string; role: Role; name: string; public_key: string }
export interface Trust { version: 1; keys: TrustedKey[] }
export interface Signer extends TrustedKey { sign(data: Uint8Array): Buffer }

const rawPublic = (key: KeyObject): Buffer => Buffer.from((key.export({ format: "jwk" }) as { x: string }).x, "base64url");

export function signerFromPem(pem: string, role: Role, name: string): Signer {
  const key = createPrivateKey(pem);
  if (key.asymmetricKeyType !== "ed25519") throw new TypeError("signing keys must be Ed25519");
  const raw = rawPublic(createPublicKey(key));
  return { keyid: sha256(raw), role, name, public_key: raw.toString("base64"), sign: (data) => edSign(null, data, key) };
}

export function generateKey(role: Role, name: string): { pem: string; signer: Signer } {
  const pem = generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" }) as string;
  return { pem, signer: signerFromPem(pem, role, name) };
}

export const publicEntry = ({ keyid, role, name, public_key }: TrustedKey): TrustedKey => ({ keyid, role, name, public_key });

/** Build a trust file, refusing key ids that do not match their key and keys that hold two roles. */
export function makeTrust(keys: TrustedKey[]): Trust {
  const seen = new Set<string>();
  for (const k of keys) {
    const raw = Buffer.from(k.public_key, "base64");
    if (raw.length !== 32 || sha256(raw) !== k.keyid) throw new TypeError(`key id does not match the public key for ${k.name}`);
    if (k.role !== "authority" && k.role !== "gate") throw new TypeError(`unknown role for ${k.name}`);
    if (seen.has(k.keyid)) throw new TypeError(`key ${k.keyid.slice(0, 12)} is listed twice; one key may hold only one role`);
    seen.add(k.keyid);
  }
  return { version: 1, keys: keys.map(publicEntry) };
}

export function pae(type: string, body: Uint8Array): Buffer {
  return Buffer.concat([Buffer.from(`DSSEv1 ${Buffer.byteLength(type)} ${type} ${body.length} `), body]);
}

export function seal(type: string, payload: unknown, signer: Signer): Envelope {
  const body = Buffer.from(canon(payload));
  return { payloadType: type, payload: body.toString("base64"), signatures: [{ keyid: signer.keyid, sig: signer.sign(pae(type, body)).toString("base64") }] };
}

/** Check one envelope and return its payload. Throws on anything unexpected. */
export function unseal<T>(env: Envelope, type: string, role: Role, trust: Trust): { payload: T; hash: string; key: TrustedKey } {
  if (env?.payloadType !== type || typeof env.payload !== "string" || !Array.isArray(env.signatures) || env.signatures.length !== 1)
    throw new Error("not a valid envelope of the expected type");
  const { keyid, sig } = env.signatures[0]!;
  const key = trust.keys.find((k) => k.keyid === keyid);
  if (!key) throw new Error("signed by an unknown key");
  if (key.role !== role) throw new Error(`signed by a ${key.role} key where a ${role} key is required`);
  const body = Buffer.from(env.payload, "base64");
  const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(key.public_key, "base64").toString("base64url") }, format: "jwk" });
  if (typeof sig !== "string" || !edVerify(null, pae(type, body), pub, Buffer.from(sig, "base64"))) throw new Error("signature does not verify");
  const text = body.toString("utf8");
  const payload = JSON.parse(text) as T;
  if (canon(payload) !== text) throw new Error("payload is not canonical JSON");
  return { payload, hash: sha256(body), key };
}
