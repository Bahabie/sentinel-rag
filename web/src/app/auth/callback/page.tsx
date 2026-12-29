"use client";

import React, { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { useAuth } from "@/components/AuthProvider";
import { SentinelBrandLockup } from "@/components/SentinelBrandLockup";
import { completeOidcCallback } from "@/lib/oidc";

export default function OidcCallbackPage(): React.JSX.Element {
  const router = useRouter();
  const { status, oidcConfig, authMode, completeOidcLogin, startLogin } =
    useAuth();
  const [callbackError, setCallbackError] = useState<string | null>(null);

  useEffect(() => {
    if (status === "loading") {
      return;
    }
    if (authMode !== "oidc" || !oidcConfig) {
      setCallbackError("OIDC authentication is not enabled on this backend.");
      return;
    }

    const searchParams = new URLSearchParams(window.location.search);
    // Strip authorization code & state from the browser URL bar immediately.
    window.history.replaceState({}, document.title, window.location.pathname);

    let cancelled = false;
    void completeOidcCallback(oidcConfig, searchParams)
      .then((tokens) =>
        completeOidcLogin(
          tokens.access_token,
          tokens.expires_in,
          tokens.id_token,
        ),
      )
      .then(() => {
        if (!cancelled) {
          router.replace("/");
        }
      })
      .catch((err: unknown) => {
        if (cancelled) {
          return;
        }
        setCallbackError(
          err instanceof Error
            ? err.message
            : "Unable to complete SSO sign-in.",
        );
      });

    return () => {
      cancelled = true;
    };
  }, [status, authMode, oidcConfig, completeOidcLogin, router]);

  return (
    <div className="sentinel-canvas flex min-h-screen flex-col items-center justify-center p-6">
      <div className="glass-popover w-full max-w-md rounded-3xl p-8 text-center">
        <div className="mb-5 flex justify-center">
          <SentinelBrandLockup />
        </div>

        {callbackError ? (
          <div className="space-y-4">
            <h1 className="text-base font-semibold text-[var(--text-primary)]">
              Sign-in failed
            </h1>
            <p className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600">
              {callbackError}
            </p>
            <div className="flex items-center justify-center gap-2 pt-2">
              <button
                type="button"
                onClick={() => router.replace("/")}
                className="g-capsule g-pill-neutral rounded-full px-4 py-2 text-xs font-medium"
              >
                Back to Workbench
              </button>
              {oidcConfig ? (
                <button
                  type="button"
                  onClick={() => {
                    void startLogin();
                  }}
                  className="primary-cta rounded-full px-4 py-2 text-xs font-semibold"
                >
                  Retry SSO Sign-In
                </button>
              ) : null}
            </div>
          </div>
        ) : (
          <div className="space-y-2">
            <h1 className="text-base font-semibold text-[var(--text-primary)]">
              Completing zero-trust SSO handshake…
            </h1>
            <p className="text-xs text-[var(--text-muted)]">
              Exchanging single-use PKCE authorization code directly with your
              identity provider. Access tokens remain strictly in React memory.
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
