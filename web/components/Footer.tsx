import Link from "next/link";
import { GITHUB, NAV } from "@/lib/site";
import { Logo } from "./ui";

export function Footer() {
  const cols = NAV.filter((n) => n.children);
  return (
    <footer className="site-foot">
      <div className="foot-grid">
        <div>
          <Logo />
          <p className="mute" style={{ maxWidth: "34ch", marginTop: 16 }}>Open-source tools for checking agent permissions and verifying the effects of tool calls.</p>
        </div>
        {cols.map((c) => (
          <div key={c.href}>
            <div className="label">{c.title}</div>
            <ul>{c.children!.map((x) => <li key={x.href}><Link href={x.href}>{x.title}</Link></li>)}</ul>
          </div>
        ))}
        <div>
          <div className="label">Lab</div>
          <ul>
            <li><Link href="/agent-warden/">Agent Warden</Link></li>
            <li><Link href="/method/">Method</Link></li>
            <li><Link href="/about/">About</Link></li>
            <li><a href={GITHUB}>GitHub</a></li>
            <li><a href={`${GITHUB}/issues`}>Report an issue</a></li>
          </ul>
        </div>
      </div>
      <div className="foot-base">
        <span>© 2026 Archymedes · Kigali · Apache-2.0</span>
        <span>Agenda chosen with Orion and cdm · 4 Dec 2026</span>
      </div>
    </footer>
  );
}
