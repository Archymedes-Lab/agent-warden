"use client";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { GITHUB, NAV, breadcrumbs, isActive, search, type NavItem } from "@/lib/site";
import { version } from "@/lib/release";
import { Icon, Logo } from "./ui";

/** App shell: fixed sidebar (drawer on mobile), top bar with breadcrumbs and command search. */
export function Shell({ children, footer }: { children: React.ReactNode; footer: React.ReactNode }) {
  const path = usePathname() ?? "/";
  const [open, setOpen] = useState(false);
  useEffect(() => setOpen(false), [path]);
  return (
    <div className={`shell${open ? " drawer-open" : ""}`}>
      <a className="skip" href="#content">Skip to content</a>
      <Sidebar path={path} />
      {open && <div className="scrim" onClick={() => setOpen(false)} aria-hidden />}
      <div className="main-col">
        <Topbar path={path} onMenu={() => setOpen((o) => !o)} open={open} />
        <main id="content">{children}</main>
        {footer}
      </div>
    </div>
  );
}

function Sidebar({ path }: { path: string }) {
  return (
    <aside className="sidebar" aria-label="Site">
      <Link href="/" className="side-logo" aria-label="Archymedes Safety home"><Logo /></Link>
      <div className="side-label">Navigation</div>
      <nav>
        <ul className="side-nav">
          {NAV.map((item) => {
            const active = isActive(item.href, path);
            const Item = item.separate ? "a" : Link;
            return (
              <li key={item.href}>
                <Item href={item.href} className={`side-item${active ? " on" : ""}`} aria-current={path === item.href ? "page" : undefined}>
                  <Icon name={item.icon ?? "chevron"} size={18} />
                  <span>{item.title}</span>
                  {item.children && <em className="count">{item.children.length}</em>}
                </Item>
                {item.children && active && (
                  <ul className="side-sub">
                    {item.children.map((c) => (
                      <li key={c.href}>
                        <Link href={c.href} className={path === c.href ? "on" : undefined} aria-current={path === c.href ? "page" : undefined}>{c.title}</Link>
                      </li>
                    ))}
                  </ul>
                )}
              </li>
            );
          })}
        </ul>
      </nav>
      <div className="side-foot">
        <div className="side-label">Status</div>
        <Link href="/agent-warden/" className="side-status"><span className="tag ok">Agent Warden</span><span className="mono mute">v{version}</span></Link>
        <Link href="/benchmark/" className="side-status"><span className="tag ok">Model evals</span><span className="mono mute">phase 2</span></Link>
        <a className="side-gh" href={GITHUB}><Icon name="github" size={16} /> Archymedes-Lab/agent-warden</a>
      </div>
    </aside>
  );
}

function Topbar({ path, onMenu, open }: { path: string; onMenu: () => void; open: boolean }) {
  const crumbs = breadcrumbs(path);
  return (
    <header className="topbar">
      <button className="icon-btn menu-btn" onClick={onMenu} aria-label={open ? "Close menu" : "Open menu"} aria-expanded={open}>
        <Icon name={open ? "x" : "menu"} size={18} />
      </button>
      <nav className="crumbs" aria-label="Breadcrumb">
        <ol>
          {crumbs.map((c, i) => (
            <li key={c.href}>
              {i < crumbs.length - 1 ? <Link href={c.href}>{c.title}</Link> : <span aria-current="page">{c.title}</span>}
            </li>
          ))}
        </ol>
      </nav>
      <CommandSearch />
      <a className="top-gh" href={GITHUB}><Icon name="github" size={16} /><span>GitHub</span></a>
    </header>
  );
}

function CommandSearch() {
  const router = useRouter();
  const [q, setQ] = useState("");
  const [focus, setFocus] = useState(false);
  const [sel, setSel] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const results = search(q);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); input.current?.focus(); }
      if (e.key === "/" && document.activeElement?.tagName !== "INPUT" && document.activeElement?.tagName !== "TEXTAREA") { e.preventDefault(); input.current?.focus(); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  useEffect(() => setSel(0), [q]);
  const go = ({ href, separate }: NavItem) => { setQ(""); input.current?.blur(); if (separate) window.location.assign(href); else router.push(href); };
  return (
    <div className="cmd" role="search">
      <Icon name="search" size={16} />
      <input
        ref={input} value={q} placeholder="Type a command…" aria-label="Search pages" role="combobox" aria-expanded={focus && results.length > 0} aria-controls="cmd-list"
        onChange={(e) => setQ(e.target.value)} onFocus={() => setFocus(true)} onBlur={() => setTimeout(() => setFocus(false), 120)}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown") { e.preventDefault(); setSel((s) => Math.min(s + 1, results.length - 1)); }
          if (e.key === "ArrowUp") { e.preventDefault(); setSel((s) => Math.max(s - 1, 0)); }
          if (e.key === "Enter" && results[sel]) go(results[sel]!);
          if (e.key === "Escape") input.current?.blur();
        }}
      />
      <kbd>⌘K</kbd>
      {focus && (
        <ul className="cmd-list" id="cmd-list" role="listbox">
          {results.length === 0 && <li className="none">No page matches “{q}”</li>}
          {results.map((r, i) => (
            <li key={r.href} role="option" aria-selected={i === sel} className={i === sel ? "sel" : undefined} onMouseDown={(e) => { e.preventDefault(); go(r); }} onMouseEnter={() => setSel(i)}>
              <span className="cmd-trail">{r.trail.length > 1 ? r.trail.slice(0, -1).map((t) => t.title).join(" / ") : "Page"}</span>
              <strong>{r.title}</strong>
              {r.blurb && <span className="cmd-blurb">{r.blurb}</span>}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
