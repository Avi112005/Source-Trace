"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useTheme } from "next-themes";
import { Moon, Sun } from "lucide-react";
import { useIsClient } from "@/hooks/useIsClient";

const links = [
  { name: "Ask", href: "/" },
  { name: "Documents", href: "/documents" },
];

export function SiteHeader() {
  const pathname = usePathname();
  const { resolvedTheme, setTheme } = useTheme();
  const isClient = useIsClient();
  const isDark = isClient && resolvedTheme === "dark";

  return (
    <header className="sticky top-0 z-40 border-b border-rule bg-paper/70 backdrop-blur-md">
      <div className="mx-auto flex h-16 w-full max-w-[1440px] items-center justify-between px-5 md:px-12">
        <Link href="/" className="group flex items-center gap-2.5" aria-label="Source Trace, home">
          {/* the mark: a page with its traced line */}
          <span className="edge glass grid size-8 place-items-center rounded-[9px]" aria-hidden="true">
            <svg viewBox="0 0 16 16" className="size-4">
              <path d="M4 2.5h5.5L12 5v8.5H4z" fill="none" stroke="currentColor" strokeWidth="1.2" strokeLinejoin="round" className="text-graphite" />
              <rect x="5.6" y="8" width="4.8" height="1.6" rx=".8" className="fill-highlighter" />
            </svg>
          </span>
          <span className="display whitespace-nowrap text-[1.2rem] leading-none tracking-[-0.02em] sm:text-[1.35rem]">Source Trace</span>
        </Link>

        <nav aria-label="Main" className="flex items-center gap-1">
          {links.map((link) => {
            const active = link.href === "/" ? pathname === "/" : pathname.startsWith(link.href);
            return (
              <Link
                key={link.href}
                href={link.href}
                aria-current={active ? "page" : undefined}
                className={`press rounded-full px-3 py-1.5 text-[0.85rem] font-medium sm:px-3.5 sm:text-[0.875rem] ${
                  active ? "bg-glass-2 text-ink shadow-[inset_0_0_0_1px_var(--rule-strong)]" : "text-graphite hover:bg-glass hover:text-ink"
                }`}
              >
                {link.name}
              </Link>
            );
          })}
          <span className="mx-1.5 hidden h-5 w-px bg-rule sm:block" aria-hidden="true" />
          <button
            type="button"
            onClick={() => setTheme(isDark ? "light" : "dark")}
            className="press grid size-9 place-items-center rounded-full text-graphite hover:bg-glass hover:text-ink"
            aria-label={isDark ? "Use light theme" : "Use dark theme"}
          >
            {isClient ? isDark ? <Sun className="size-[17px]" strokeWidth={1.6} /> : <Moon className="size-[17px]" strokeWidth={1.6} /> : <span className="size-[17px]" />}
          </button>
        </nav>
      </div>
    </header>
  );
}
