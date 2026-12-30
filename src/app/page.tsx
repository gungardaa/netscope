import { Suspense } from "react";
import { Directory, FilteredDirectory } from "@/components/directory";
import { catalogItems } from "@/lib/tools/catalog";
import { toolRegistry } from "@/lib/tools/catalog-entries";
export default function HomePage() {
  const items = catalogItems(toolRegistry);
  return (
    <Suspense fallback={<Directory items={items} />}>
      <FilteredDirectory items={items} />
    </Suspense>
  );
}
