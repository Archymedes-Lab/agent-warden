import type { Metadata } from "next";
import { IBM_Plex_Mono, Inter } from "next/font/google";
import { Footer } from "@/components/Footer";
import { Shell } from "@/components/Shell";
import "./globals.css";

const inter = Inter({ subsets: ["latin"], weight: ["300", "400", "500"], variable: "--font-sans", display: "swap" });
const plex = IBM_Plex_Mono({ subsets: ["latin"], weight: ["400", "500"], variable: "--font-mono", display: "swap" });

export const viewport = { themeColor: "#f7f7f4", colorScheme: "light" as const };

const description = "Download Agent Warden for task authorization and verified tool outcomes. Explore open-source agent safety research and browser tools.";
export const metadata: Metadata = {
  metadataBase: new URL("https://safety.archymedes.xyz"),
  title: { default: "Archymedes Safety · Verifiable Agency", template: "%s · Archymedes Safety" },
  description,
  openGraph: { type: "website", siteName: "Archymedes Safety", title: "Archymedes Safety · Verifiable Agency", description, url: "https://safety.archymedes.xyz" },
  twitter: { card: "summary", title: "Archymedes Safety · Verifiable Agency", description },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${inter.variable} ${plex.variable}`}>
      <body>
        <Shell footer={<Footer />}>{children}</Shell>
      </body>
    </html>
  );
}
