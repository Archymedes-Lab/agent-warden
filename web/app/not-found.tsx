import Link from "next/link";
import { PageHead } from "@/components/PageHead";

export default function NotFound() {
  return (
    <div className="page narrow">
      <PageHead label="404" title="Page not found" lede="This page does not exist or has moved. Try the search above (⌘K), or start from one of these." />
      <div className="btns"><Link className="btn act" href="/">Overview</Link><Link className="btn ghost" href="/research/">Research</Link><Link className="btn ghost" href="/tools/">Tools</Link></div>
    </div>
  );
}
