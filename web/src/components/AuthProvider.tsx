"use client";

import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";
import {
  ApiClientError,
  fetchActiveContext,
  fetchAuthConfig,
  fetchDemoBootstrap,
  fetchTenantSummary,
} from "@/lib/api";
import { startOidcLogin } from "@/lib/oidc";
import type {
  ActiveIdentity,
  DemoBootstrapResponse,
  OidcPublicConfig,
} from "@/lib/types";

export interface AuthContextValue {
  readonly status: "loading" | "ready" | "error";
  readonly error: string | null;
  readonly authMode: "static" | "oidc" | null;
  readonly demoModeEnabled: boolean;
  readonly oidcConfig: OidcPublicConfig | null;
  readonly identities: readonly ActiveIdentity[];
  readonly activeIdentity: ActiveIdentity | null;
  readonly demoBootstrap: DemoBootstrapResponse | null;
  readonly selectDemoPersona: (personaKey: string) => void;
  readonly refreshAuth: () => Promise<void>;
  readonly startLogin: () => Promise<void>;
  readonly completeOidcLogin: (
    accessToken: string,
    expiresInSeconds: number,
    idToken: string | null,
  ) => Promise<void>;
  readonly signOut: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({
  children,
}: {
  readonly children: React.ReactNode;
}): React.JSX.Element {
  const [status, setStatus] = useState<"loading" | "ready" | "error">("loading");
  const [error, setError] = useState<string | null>(null);
  const [authMode, setAuthMode] = useState<"static" | "oidc" | null>(null);
  const [demoModeEnabled, setDemoModeEnabled] = useState<boolean>(false);
  const [oidcConfig, setOidcConfig] = useState<OidcPublicConfig | null>(null);

  // Ephemeral in-memory credentials only (zero localStorage / sessionStorage / cookies).
  const [demoBootstrap, setDemoBootstrap] = useState<DemoBootstrapResponse | null>(null);
  const [demoIdentities, setDemoIdentities] = useState<readonly ActiveIdentity[]>([]);
  const [activePersonaKey, setActivePersonaKey] = useState<string | null>(null);
  const [oidcIdentity, setOidcIdentity] = useState<ActiveIdentity | null>(null);
  const [oidcIdToken, setOidcIdToken] = useState<string | null>(null);

  const loadAuthBootstrap = useCallback(async () => {
    setStatus("loading");
    setError(null);
    try {
      const cfg = await fetchAuthConfig();
      setAuthMode(cfg.auth_mode);
      setDemoModeEnabled(cfg.demo_mode_enabled);
      setOidcConfig(cfg.oidc);

      if (cfg.demo_mode_enabled) {
        const data = await fetchDemoBootstrap();
        const now = Date.now();
        const mapped: ActiveIdentity[] = data.personas.map((p) => ({
          mode: "demo",
          persona_key: p.persona_key,
          display_name: p.display_name,
          tenant_id: p.tenant_id,
          tenant_name: p.tenant_name,
          user_id: p.user_id,
          roles: p.roles,
          access_token: p.access_token,
          expires_at_ms: now + p.expires_in_seconds * 1000,
        }));
        setDemoBootstrap(data);
        setDemoIdentities(mapped);
        setActivePersonaKey((prev) => {
          if (prev && mapped.some((m) => m.persona_key === prev)) {
            return prev;
          }
          return mapped[0]?.persona_key ?? null;
        });
      } else {
        setDemoBootstrap(null);
        setDemoIdentities([]);
      }
      setStatus("ready");
    } catch (err: unknown) {
      setStatus("error");
      if (err instanceof ApiClientError) {
        setError(err.message);
      } else if (err instanceof Error) {
        setError(err.message);
      } else {
        setError("Failed to initialize authentication configuration.");
      }
    }
  }, []);

  useEffect(() => {
    void loadAuthBootstrap();
  }, [loadAuthBootstrap]);

  const activeIdentity: ActiveIdentity | null = useMemo(() => {
    if (authMode === "oidc") {
      return oidcIdentity;
    }
    if (demoIdentities.length === 0) {
      return null;
    }
    return (
      demoIdentities.find((p) => p.persona_key === activePersonaKey) ??
      demoIdentities[0] ??
      null
    );
  }, [authMode, demoIdentities, activePersonaKey, oidcIdentity]);

  const selectDemoPersona = useCallback((personaKey: string) => {
    setActivePersonaKey(personaKey);
  }, []);

  const startLogin = useCallback(async () => {
    if (!oidcConfig) {
      throw new Error("OIDC configuration is not loaded.");
    }
    await startOidcLogin(oidcConfig);
  }, [oidcConfig]);

  const completeOidcLogin = useCallback(
    async (
      accessToken: string,
      expiresInSeconds: number,
      idToken: string | null,
    ) => {
      const ctx = await fetchActiveContext(accessToken);
      let tenantName = ctx.tenant_id.slice(0, 8);
      try {
        const summary = await fetchTenantSummary(accessToken);
        tenantName = summary.name;
      } catch {
        // Non-fatal fallback if summary cannot be fetched immediately.
      }
      setOidcIdentity({
        mode: "oidc",
        persona_key: `oidc:${ctx.tenant_id}:${ctx.user_id}`,
        display_name: ctx.user_id,
        tenant_id: ctx.tenant_id,
        tenant_name: tenantName,
        user_id: ctx.user_id,
        roles: ctx.roles,
        access_token: accessToken,
        expires_at_ms: Date.now() + expiresInSeconds * 1000,
      });
      setOidcIdToken(idToken);
    },
    [],
  );

  const signOut = useCallback(() => {
    const endSession = oidcConfig?.end_session_endpoint ?? null;
    const hint = oidcIdToken;
    setOidcIdentity(null);
    setOidcIdToken(null);
    if (authMode === "oidc" && endSession) {
      const params = new URLSearchParams({
        post_logout_redirect_uri: window.location.origin,
      });
      if (hint) {
        params.set("id_token_hint", hint);
      }
      window.location.assign(`${endSession}?${params.toString()}`);
    }
  }, [authMode, oidcConfig, oidcIdToken]);

  const value: AuthContextValue = useMemo(
    () => ({
      status,
      error,
      authMode,
      demoModeEnabled,
      oidcConfig,
      identities: demoIdentities,
      activeIdentity,
      demoBootstrap,
      selectDemoPersona,
      refreshAuth: loadAuthBootstrap,
      startLogin,
      completeOidcLogin,
      signOut,
    }),
    [
      status,
      error,
      authMode,
      demoModeEnabled,
      oidcConfig,
      demoIdentities,
      activeIdentity,
      demoBootstrap,
      selectDemoPersona,
      loadAuthBootstrap,
      startLogin,
      completeOidcLogin,
      signOut,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (ctx === null) {
    throw new Error("useAuth must be used inside <AuthProvider>.");
  }
  return ctx;
}
