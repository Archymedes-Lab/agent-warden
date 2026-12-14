import Link from "next/link";
import type { Writeup } from "@/lib/content";
import { PageHead } from "./PageHead";
import { Rich } from "./Rich";

const slug = (h: string) => h.toLowerCase().replace(/[^a-z0-9]+/g, "-");
const nn = (i: number) => String(i + 1).padStart(2, "0");

/** Long-form page: content column plus an "On this page" rail. */
export function Article({ w, rank, next }: { w: Writeup; rank?: React.ReactNode; next?: { href: string; title: string } }) {
  return (
    <div className="page">
      <div className="article">
        <div>
          <PageHead label={w.kicker} title={w.title} lede={<Rich text={w.oneLine} />} />
          {w.sections.map((s, i) => (
            <section key={s.h} id={slug(s.h)}>
              <h2><b>{nn(i)}</b>{s.h}</h2>
              {s.p?.map((p, j) => <p key={j}><Rich text={p} /></p>)}
              {s.list && <ul>{s.list.map((l, j) => <li key={j}><Rich text={l} /></li>)}</ul>}
            </section>
          ))}
          {next && (
            <Link className="next-link" href={next.href}><span className="label">Next</span><span>{next.title} →</span></Link>
          )}
        </div>
        <aside className="rail" aria-label="On this page">
          <div className="side-label" style={{ padding: 0 }}>On this page</div>
          <ul className="toc">{w.sections.map((s, i) => <li key={s.h}><a href={`#${slug(s.h)}`}><b>{nn(i)}</b>{s.h}</a></li>)}</ul>
          {w.tool && <Link className="btn act" href={`/tools/${w.tool}/`}>Open the tool</Link>}
          {rank}
        </aside>
      </div>
    </div>
  );
}
