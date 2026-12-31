import type { Finding } from "@/lib/local/security-headers";

export function ResultFindings({ items }: { items: readonly Finding[] }) {
  if (!items.length) return null;
  return (
    <ul className="findings" aria-label="Findings">
      {items.map(({ rule, status, evidence, action, limit }, index) => (
        <li key={rule + index}>
          <h3>{rule}</h3>
          <p>
            <strong>{status}.</strong> {evidence}
          </p>
          <p>{action}</p>
          <p className="field-hint">{limit}</p>
        </li>
      ))}
    </ul>
  );
}

export function ResultFacts({
  items,
}: {
  items: ReadonlyArray<readonly [label: string, value: string]>;
}) {
  return (
    <dl className="result-facts">
      {items.map(([label, value], index) => (
        <div key={label + index}>
          <dt>{label}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function ResultTable({
  headers,
  rows,
  label = "Results table",
}: {
  headers: string[];
  rows: string[][];
  label?: string;
}) {
  return (
    <div className="result-table" tabIndex={0} role="region" aria-label={label}>
      <table>
        <thead>
          <tr>
            {headers.map((header) => (
              <th key={header} scope="col">
                {header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr key={index}>
              {row.map((cell, column) => (
                <td key={column}>{cell}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export type TitledResultTable = {
  title: string;
  headers: string[];
  rows: string[][];
};

export function ResultTables({
  tables,
}: {
  tables: readonly TitledResultTable[];
}) {
  return tables.map(({ title, headers, rows }) => (
    <section
      className={
        headers.length === 2
          ? "diagnostic-detail compact-table"
          : "diagnostic-detail"
      }
      key={title}
    >
      <h3>{title}</h3>
      <ResultTable label={title} headers={headers} rows={rows} />
    </section>
  ));
}
