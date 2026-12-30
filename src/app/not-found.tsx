import Link from "next/link";
import { ArrowLeft } from "lucide-react";
export default function NotFound() {
  return (
    <section className="reading">
      <div className="page-head">
        <small>404</small>
        <h1>Page not found</h1>
        <p>This address does not lead to an available page.</p>
      </div>
      <Link className="text-link" href="/">
        <ArrowLeft size={16} />
        Browse tools
      </Link>
    </section>
  );
}
