import { addressesIn } from "../lib/risks";
import type { Bundle } from "../types";
import { Ioc } from "./Ioc";
import { Card, Section } from "./ui/Card";
import { EmptyState } from "./ui/EmptyState";

export function SurfaceChips({ bundle }: { bundle: Bundle }) {
  const addresses = addressesIn(bundle);
  if (!addresses.length && !bundle.discovered_hostnames.length) {
    return <EmptyState title="No hostnames or IP addresses" body="Nothing was discovered for this target." />;
  }
  return (
    <div className="grid gap-6 md:grid-cols-2">
      <IndicatorList title="Hostnames" values={bundle.discovered_hostnames} />
      <IndicatorList title="IP addresses" values={addresses} />
    </div>
  );
}

function IndicatorList({ title, values }: { title: string; values: string[] }) {
  return (
    <Section title={title} count={values.length}>
      <Card className="relative max-h-72 overflow-y-auto">
        <ul className="divide-y divide-line" tabIndex={0} aria-label={title}>
          {values.map((value) => (
            <li key={value} className="px-3 py-1.5">
              <Ioc value={value} />
            </li>
          ))}
          {values.length === 0 && <li className="px-3 py-2 text-fg-3">None found</li>}
        </ul>
      </Card>
    </Section>
  );
}
