import type { Metadata } from "next";
import { Archivo, Inter, JetBrains_Mono, Source_Serif_4 } from "next/font/google";
import "./globals.css";

const inter = Inter({ subsets: ["latin"], variable: "--font-sans", display: "swap" });
const mono = JetBrains_Mono({ subsets: ["latin"], variable: "--font-mono", display: "swap" });
const serif = Source_Serif_4({ subsets: ["latin"], variable: "--font-serif", axes: ["opsz"], display: "swap" });
// The wordmark: Archivo's width axis gives the broad capitals.
const wide = Archivo({ subsets: ["latin"], variable: "--font-wide", axes: ["wdth"], display: "swap" });

export const metadata: Metadata = {
  title: "AuthScope",
  description: "A hands-on identity lab: watch real sign-ins work, then watch them break, and find the check that stops each attack.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${inter.variable} ${mono.variable} ${serif.variable} ${wide.variable}`}>
      <body>{children}</body>
    </html>
  );
}
