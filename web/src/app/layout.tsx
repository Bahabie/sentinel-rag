import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Sentinel RAG | Zero-Trust Grounding Workbench",
  description:
    "Multi-tenant zero-trust grounded retrieval, OpenFGA 0-ms revocation, Spotlighting synthesis, and visual PDF PII redaction workbench.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#090d16] text-slate-200 selection:bg-amber-400/25 selection:text-amber-200">
        {children}
      </body>
    </html>
  );
}
