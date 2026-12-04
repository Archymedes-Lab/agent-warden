/** Archymedes OS primitives: logo mark, geometric line icons, numbered section labels. */

export function Logo() {
  return (
    <span className="logo">
      {/* Mark from archymedes-os (public/icon.svg), drawn as a line glyph on the canvas. */}
      <svg viewBox="0 0 32 32" fill="none" strokeWidth={2.2} strokeLinecap="square" strokeLinejoin="miter" aria-hidden>
        <path d="M14 27H4L16.4 4.8 25.4 21" stroke="#111214" />
        <path d="M24.2 27.1 27.8 22.2" stroke="#3478e5" />
      </svg>
      <span className="logo-word">ARCHYMEDES<span>SAFETY_</span></span>
    </span>
  );
}

const PATHS: Record<string, string> = {
  arrow: "M5 15 15 5M8 5h7v7",
  check: "M4 10.5 8 14.5 16 5.5",
  x: "M5 5l10 10M15 5 5 15",
  terminal: "M4 6l4 4-4 4M10 15h6",
  code: "M7 6l-4 4 4 4M13 6l4 4-4 4M11 4 9 16",
  cube: "M10 2.5 17 6.5v7L10 17.5 3 13.5v-7zM3 6.5l7 4 7-4M10 10.5v7",
  nodes: "M10 3.5a2 2 0 1 1 0 .01M4.5 14.5a2 2 0 1 1 0 .01M15.5 14.5a2 2 0 1 1 0 .01M9 6 5.5 12.5M11 6l3.5 6.5",
  layers: "M10 3 17 7l-7 4-7-4zM3 10.5l7 4 7-4M3 14l7 4 7-4",
  bolt: "M11 2.5 4.5 11H10l-1 6.5L15.5 9H10z",
  lock: "M5 9h10v8H5zM7 9V6.5a3 3 0 0 1 6 0V9",
  chart: "M3 17h14M5 14V9M9 14V5M13 14v-7M17 14v-3",
  shield: "M10 2.5 16.5 5v5c0 4-3 6.5-6.5 7.5C6.5 16.5 3.5 14 3.5 10V5z",
  eye: "M2.5 10S5.5 4.5 10 4.5 17.5 10 17.5 10 14.5 15.5 10 15.5 2.5 10 2.5 10zM10 8a2 2 0 1 1 0 4 2 2 0 0 1 0-4z",
  home: "M3 9.5 10 3.5l7 6V17h-5v-5H8v5H3z",
  flask: "M8 2.5h4M8.5 2.5v5L3.5 16a1 1 0 0 0 .9 1.5h11.2a1 1 0 0 0 .9-1.5L11.5 7.5v-5M6 12.5h8",
  grid: "M3 3h6v6H3zM11 3h6v6h-6zM3 11h6v6H3zM11 11h6v6h-6z",
  tool: "M12.5 3a4 4 0 0 0-4.6 5.3L3 13.2 6.8 17l4.9-4.9A4 4 0 0 0 17 7.5l-2.5 2.5-3-.5-.5-3z",
  compass: "M10 2.5a7.5 7.5 0 1 1 0 15 7.5 7.5 0 0 1 0-15zM13 7l-1.8 4.2L7 13l1.8-4.2z",
  info: "M10 2.5a7.5 7.5 0 1 1 0 15 7.5 7.5 0 0 1 0-15zM10 9v5M10 6v.5",
  menu: "M3 5h14M3 10h14M3 15h14",
  search: "M8.5 3a5.5 5.5 0 1 1 0 11 5.5 5.5 0 0 1 0-11zM12.5 12.5 17 17",
  github: "M7.5 16c-3.5 1-3.5-1.5-5-2M12.5 18v-2.8a2.4 2.4 0 0 0-.7-1.9c2.3-.3 4.7-1.1 4.7-5a3.9 3.9 0 0 0-1-2.7 3.6 3.6 0 0 0-.1-2.7s-.9-.3-2.8 1a9.6 9.6 0 0 0-5 0C5.7 2.6 4.8 2.9 4.8 2.9a3.6 3.6 0 0 0-.1 2.7 3.9 3.9 0 0 0-1 2.7c0 3.9 2.4 4.7 4.7 5a2.4 2.4 0 0 0-.7 1.9V18",
  chevron: "M8 5l5 5-5 5",
  database: "M4 5c0-1.4 2.7-2.5 6-2.5s6 1.1 6 2.5-2.7 2.5-6 2.5S4 6.4 4 5zM4 5v10c0 1.4 2.7 2.5 6 2.5s6-1.1 6-2.5V5M4 10c0 1.4 2.7 2.5 6 2.5s6-1.1 6-2.5",
};
export type IconName = keyof typeof PATHS;

export function Icon({ name, size = 20 }: { name: IconName; size?: number }) {
  return (
    <svg viewBox="0 0 20 20" width={size} height={size} fill="none" stroke="currentColor" strokeWidth={1.3} strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      <path d={PATHS[name]} />
    </svg>
  );
}

export function Sec({ n, children }: { n: number; children: React.ReactNode }) {
  return <div className="sec"><b>{String(n).padStart(2, "0")}</b><span>{children}</span></div>;
}
