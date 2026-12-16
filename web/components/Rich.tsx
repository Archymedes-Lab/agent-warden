import Link from "next/link";
import { Fragment } from "react";

/** Inline **bold**, *italic*, `code` and [internal links](/path/) for the written content. Text only, no HTML.
 *  Links must be site paths (start with "/"); anything else renders as plain text. */
export function Rich({ text }: { text: string }) {
  const parts = text.split(/(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`|\[[^\]]+\]\(\/[^)\s]*\))/g);
  return (
    <>
      {parts.map((p, i) => {
        const link = /^\[([^\]]+)\]\((\/[^)\s]*)\)$/.exec(p);
        return link ? <Link key={i} href={link[2]!}>{link[1]}</Link>
          : p.startsWith("**") ? <strong key={i}>{p.slice(2, -2)}</strong>
          : p.startsWith("`") ? <code key={i}>{p.slice(1, -1)}</code>
          : p.startsWith("*") && p.length > 2 ? <em key={i}>{p.slice(1, -1)}</em>
          : <Fragment key={i}>{p}</Fragment>;
      })}
    </>
  );
}
