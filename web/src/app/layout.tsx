import type { Metadata } from "next";
import { AuthProvider } from "@/components/AuthProvider";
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
    <html lang="en" data-theme="porcelain">
      <body className="sentinel-canvas min-h-screen selection:bg-blue-600/20 selection:text-blue-900">
        <AuthProvider>{children}</AuthProvider>
      </body>
    </html>
  );
}
