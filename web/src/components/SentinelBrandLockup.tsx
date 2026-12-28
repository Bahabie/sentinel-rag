"use client";

import React, { useId } from "react";

export interface SentinelBrandLockupProps {
  readonly showSubtitle?: boolean;
}

/**
 * Original Sentinel-RAG enterprise brand mark & two-tone wordmark lockup.
 *
 * Visual language:
 * - Unboxed vector emblem uniting overlapping translucent frosted-glass shield
 *   facets (harmonizing with web/public/icons/ & Proton-style layered geometry)
 *   and a concave 4-point intelligence spark (Gemini-inspired grounded synthesis).
 * - Two-tone geometric wordmark ("Sentinel" in deep primary ink + "RAG" in
 *   Cobalt-to-Violet brand gradient) separated from "Zero-Trust Workbench" by
 *   a 1px vertical hairline.
 */
export function SentinelBrandLockup({
  showSubtitle = true,
}: SentinelBrandLockupProps): React.JSX.Element {
  const rawId = useId().replace(/:/g, "");
  const clipId = `sentinel-clip-${rawId}`;
  const coreGradId = `sentinel-core-${rawId}`;
  const rightFoldGradId = `sentinel-rfold-${rawId}`;
  const frostGradId = `sentinel-frost-${rawId}`;
  const rimGradId = `sentinel-rim-${rawId}`;
  const sparkGradId = `sentinel-spark-${rawId}`;

  const shieldPath =
    "M 14.65 3.05 C 15.52 2.70 16.48 2.70 17.35 3.05 L 25.40 6.20 C 26.68 6.70 27.50 7.94 27.50 9.32 L 27.50 15.55 C 27.50 21.38 23.12 26.42 17.32 28.96 C 16.48 29.33 15.52 29.33 14.68 28.96 C 8.88 26.42 4.50 21.38 4.50 15.55 L 4.50 9.32 C 4.50 7.94 5.32 6.70 6.60 6.20 Z";

  return (
    <div
      className="inline-flex select-none items-center"
      aria-label="Sentinel-RAG — Zero-Trust Workbench"
    >
      {/* Unboxed Layered Glass Shield + Concave Intelligence Spark */}
      <svg
        width={26}
        height={26}
        viewBox="0 0 32 32"
        fill="none"
        aria-hidden="true"
        className="h-[26px] w-[26px] shrink-0"
      >
        <defs>
          <clipPath id={clipId}>
            <path d={shieldPath} />
          </clipPath>

          {/* Deep Cobalt -> Royal Indigo -> Luminous Violet Core */}
          <linearGradient
            id={coreGradId}
            x1="5"
            y1="3"
            x2="27.5"
            y2="29"
            gradientUnits="userSpaceOnUse"
          >
            <stop offset="0%" stopColor="#1D4ED8" />
            <stop offset="44%" stopColor="#4F46E5" />
            <stop offset="100%" stopColor="#7C3AED" />
          </linearGradient>

          {/* Proton-Inspired Right Vertical Light-Refraction Facet */}
          <linearGradient
            id={rightFoldGradId}
            x1="21"
            y1="4"
            x2="27.5"
            y2="27"
            gradientUnits="userSpaceOnUse"
          >
            <stop offset="0%" stopColor="#C4B5FD" stopOpacity="0.46" />
            <stop offset="100%" stopColor="#93C5FD" stopOpacity="0.14" />
          </linearGradient>

          {/* Overlapping Frosted Periwinkle-Ice Glass Wing */}
          <linearGradient
            id={frostGradId}
            x1="4.5"
            y1="7.5"
            x2="23"
            y2="28.5"
            gradientUnits="userSpaceOnUse"
          >
            <stop offset="0%" stopColor="#EFF6FF" stopOpacity="0.90" />
            <stop offset="52%" stopColor="#C7D9FF" stopOpacity="0.64" />
            <stop offset="100%" stopColor="#A5B4FC" stopOpacity="0.38" />
          </linearGradient>

          {/* Outer Jewel-Cut Specular Hairline */}
          <linearGradient
            id={rimGradId}
            x1="5"
            y1="3"
            x2="27"
            y2="29"
            gradientUnits="userSpaceOnUse"
          >
            <stop offset="0%" stopColor="#FFFFFF" stopOpacity="0.82" />
            <stop offset="48%" stopColor="#93C5FD" stopOpacity="0.42" />
            <stop offset="100%" stopColor="#7C3AED" stopOpacity="0.55" />
          </linearGradient>

          {/* Concave 4-Point Grounding Spark */}
          <linearGradient
            id={sparkGradId}
            x1="10"
            y1="9"
            x2="22"
            y2="21.5"
            gradientUnits="userSpaceOnUse"
          >
            <stop offset="0%" stopColor="#FFFFFF" />
            <stop offset="100%" stopColor="#E0ECFF" />
          </linearGradient>
        </defs>

        <g clipPath={`url(#${clipId})`}>
          {/* 1. Primary Cobalt-Indigo-Violet Shield Base */}
          <path d={shieldPath} fill={`url(#${coreGradId})`} />

          {/* 2. Right Edge Translucent Lavender Refraction Band */}
          <rect
            x="20.6"
            y="2.5"
            width="7.4"
            height="27.5"
            fill={`url(#${rightFoldGradId})`}
          />

          {/* 3. Diagonal Frosted Glass Foreground Plane */}
          <path
            d="M 4.0 7.1 C 11.2 10.6 17.8 16.5 24.6 24.2 L 16.0 30.2 L 4.0 30.2 Z"
            fill={`url(#${frostGradId})`}
          />
          <path
            d="M 4.0 7.1 C 11.2 10.6 17.8 16.5 24.6 24.2"
            stroke="#FFFFFF"
            strokeOpacity="0.72"
            strokeWidth="0.9"
          />
        </g>

        {/* 4. Gemini-Inspired Concave 4-Point Grounding Spark */}
        <path
          d="M 16 8.35 C 16 12.45 18.55 15.0 22.65 15.0 C 18.55 15.0 16 17.55 16 21.65 C 16 17.55 13.45 15.0 9.35 15.0 C 13.45 15.0 16 12.45 16 8.35 Z"
          fill={`url(#${sparkGradId})`}
        />

        {/* 5. Crisp Specular Shield Border */}
        <path
          d={shieldPath}
          stroke={`url(#${rimGradId})`}
          strokeWidth="0.95"
        />
      </svg>

      {/* Two-Tone Enterprise Wordmark Lockup */}
      <div className="ml-2.5 flex items-baseline">
        <span className="text-[15.5px] font-bold tracking-[-0.028em] text-[var(--text-primary)]">
          Sentinel
        </span>
        <span className="brand-rag-accent ml-[3.5px] text-[15.5px] font-semibold tracking-[-0.02em]">
          RAG
        </span>
      </div>

      {showSubtitle ? (
        <>
          <span
            className="mx-3 hidden h-3.5 w-px bg-[var(--divider-strong)] sm:inline-block"
            aria-hidden="true"
          />
          <span className="hidden text-xs font-medium tracking-[-0.01em] text-[var(--text-muted)] sm:inline">
            Zero-Trust Workbench
          </span>
        </>
      ) : null}
    </div>
  );
}
