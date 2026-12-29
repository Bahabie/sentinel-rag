/**
 * Public SPA Authorization Code + PKCE (S256) client.
 *
 * Security invariants:
 * - Only the ephemeral single-use PKCE handshake (state, code_verifier, nonce) is stored
 *   in sessionStorage across the top-level IdP redirect, and it is deleted immediately
 *   before exchanging the authorization code.
 * - Zero access tokens, ID tokens, or refresh tokens are ever written to Web Storage or cookies.
 */

import type { OidcPublicConfig } from "./types";

const PKCE_TX_STORAGE_KEY = "sentinel_pkce_tx";
const PKCE_TX_MAX_AGE_MS = 10 * 60 * 1000;

interface PkceTransaction {
  readonly state: string;
  readonly code_verifier: string;
  readonly nonce: string;
  readonly redirect_uri: string;
  readonly created_at_ms: number;
}

export interface OidcTokenExchangeResult {
  readonly access_token: string;
  readonly expires_in: number;
  readonly id_token: string | null;
}

// React 19 Strict Mode double-invokes mount effects; deduplicate code exchange in-memory.
const inFlightExchanges = new Map<string, Promise<OidcTokenExchangeResult>>();

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function generateRandomUrlSafe(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

async function computeS256Challenge(verifier: string): Promise<string> {
  const encoded = new TextEncoder().encode(verifier);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", encoded);
  return toBase64Url(new Uint8Array(digest));
}

export function getOidcRedirectUri(): string {
  return `${window.location.origin}/auth/callback`;
}

export async function startOidcLogin(oidc: OidcPublicConfig): Promise<void> {
  if (!oidc.authorization_endpoint || !oidc.client_id) {
    throw new Error("OIDC provider configuration is missing authorization_endpoint or client_id.");
  }
  const state = generateRandomUrlSafe(24);
  const nonce = generateRandomUrlSafe(24);
  const codeVerifier = generateRandomUrlSafe(64);
  const codeChallenge = await computeS256Challenge(codeVerifier);
  const redirectUri = getOidcRedirectUri();

  const tx: PkceTransaction = {
    state,
    code_verifier: codeVerifier,
    nonce,
    redirect_uri: redirectUri,
    created_at_ms: Date.now(),
  };
  window.sessionStorage.setItem(PKCE_TX_STORAGE_KEY, JSON.stringify(tx));

  const params = new URLSearchParams({
    response_type: "code",
    client_id: oidc.client_id,
    redirect_uri: redirectUri,
    scope: oidc.scopes || "openid profile email",
    state,
    nonce,
    code_challenge: codeChallenge,
    code_challenge_method: "S256",
  });

  window.location.assign(`${oidc.authorization_endpoint}?${params.toString()}`);
}

function readAndClearPkceTransaction(): PkceTransaction {
  let raw: string | null = null;
  try {
    raw = window.sessionStorage.getItem(PKCE_TX_STORAGE_KEY);
  } finally {
    window.sessionStorage.removeItem(PKCE_TX_STORAGE_KEY);
  }
  if (!raw) {
    throw new Error("Missing or expired PKCE login state. Please initiate sign-in again.");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("Malformed PKCE login state.");
  }
  if (
    typeof parsed !== "object" ||
    parsed === null ||
    typeof (parsed as PkceTransaction).state !== "string" ||
    typeof (parsed as PkceTransaction).code_verifier !== "string" ||
    typeof (parsed as PkceTransaction).redirect_uri !== "string" ||
    typeof (parsed as PkceTransaction).created_at_ms !== "number"
  ) {
    throw new Error("Invalid PKCE login transaction record.");
  }
  const tx = parsed as PkceTransaction;
  if (Date.now() - tx.created_at_ms > PKCE_TX_MAX_AGE_MS) {
    throw new Error("OIDC sign-in request expired. Please try again.");
  }
  return tx;
}

async function performTokenExchange(
  oidc: OidcPublicConfig,
  code: string,
  stateParam: string,
): Promise<OidcTokenExchangeResult> {
  if (!oidc.token_endpoint || !oidc.client_id) {
    throw new Error("OIDC provider configuration is missing token_endpoint or client_id.");
  }
  const tx = readAndClearPkceTransaction();
  if (stateParam !== tx.state) {
    throw new Error("OIDC state verification failed.");
  }

  const formBody = new URLSearchParams({
    grant_type: "authorization_code",
    client_id: oidc.client_id,
    code,
    redirect_uri: tx.redirect_uri,
    code_verifier: tx.code_verifier,
  });

  const response = await fetch(oidc.token_endpoint, {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: formBody.toString(),
    cache: "no-store",
    credentials: "omit",
  });

  if (!response.ok) {
    throw new Error(`OIDC token exchange failed (HTTP ${response.status}).`);
  }

  const data: unknown = await response.json();
  if (
    typeof data !== "object" ||
    data === null ||
    typeof (data as { access_token?: unknown }).access_token !== "string"
  ) {
    throw new Error("OIDC token endpoint response did not include an access_token.");
  }
  const record = data as {
    access_token: string;
    expires_in?: unknown;
    id_token?: unknown;
  };
  const expiresIn =
    typeof record.expires_in === "number" && Number.isFinite(record.expires_in) && record.expires_in > 0
      ? record.expires_in
      : 900;
  return {
    access_token: record.access_token,
    expires_in: expiresIn,
    id_token: typeof record.id_token === "string" ? record.id_token : null,
  };
}

export function completeOidcCallback(
  oidc: OidcPublicConfig,
  searchParams: URLSearchParams,
): Promise<OidcTokenExchangeResult> {
  const oauthError = searchParams.get("error");
  if (oauthError) {
    window.sessionStorage.removeItem(PKCE_TX_STORAGE_KEY);
    return Promise.reject(new Error(`Identity provider rejected login (${oauthError}).`));
  }
  const code = searchParams.get("code");
  const state = searchParams.get("state");
  if (!code || !state) {
    window.sessionStorage.removeItem(PKCE_TX_STORAGE_KEY);
    return Promise.reject(new Error("Missing authorization code or state in callback URL."));
  }

  const existing = inFlightExchanges.get(code);
  if (existing) {
    return existing;
  }
  const promise = performTokenExchange(oidc, code, state).finally(() => {
    inFlightExchanges.delete(code);
  });
  inFlightExchanges.set(code, promise);
  return promise;
}
