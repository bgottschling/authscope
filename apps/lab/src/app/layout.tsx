import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "AuthScope lab",
  description: "Passkey and OIDC sign-ins, drawn step by step.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
