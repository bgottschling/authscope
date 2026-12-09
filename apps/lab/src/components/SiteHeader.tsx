import Link from "next/link";
import styles from "@/app/intro.module.css";
import { Wordmark } from "./Wordmark";

/** The header shared by the introduction, the method and the real cases. */

type Page = "intro" | "method" | "cases";

const LINKS: readonly { href: string; label: string; page?: Page }[] = [
  { href: "/method", label: "Method", page: "method" },
  { href: "/#how", label: "How it works" },
  { href: "/#modules", label: "Modules" },
  { href: "/cases", label: "Real cases", page: "cases" },
  { href: "/#why", label: "Why we built it" },
];

export function SiteHeader({ page }: { page: Page }) {
  return (
    <header className={styles.header}>
      <Link href="/" aria-label="AuthScope home" className={styles.home}>
        <Wordmark />
      </Link>
      <nav aria-label="Site" className={styles.nav}>
        {LINKS.map((l) => (
          <Link key={l.href} href={page === "intro" ? l.href.replace(/^\/#/, "#") : l.href} aria-current={l.page === page ? "page" : undefined}>
            {l.label}
          </Link>
        ))}
      </nav>
      <Link href="/lab" className={styles.primary}>
        Open the lab
      </Link>
    </header>
  );
}

export function SiteFooter() {
  return (
    <footer className={`${styles.band} ${styles.footer}`}>
      <Wordmark size={13} />
      <span>Open source under the MIT licence. Runs locally; no real accounts involved.</span>
    </footer>
  );
}
