import { Sec } from "./ui";

/** Standard page header: numbered label, title, blue dash, lede. */
export function PageHead({ label, title, lede, children }: { label: string; title: React.ReactNode; lede?: React.ReactNode; children?: React.ReactNode }) {
  return (
    <header className="page-head">
      <Sec n={1}>{label}</Sec>
      <h1 className="headline">{title}</h1>
      <span className="dash" />
      {lede && <p className="lede">{lede}</p>}
      {children}
    </header>
  );
}
