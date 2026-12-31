import { ResultFacts, ResultTable } from "./result-data";
import {
  resolvers,
  recordTypes,
  type DnsObservation,
  type RdapResult,
} from "@/lib/network/types";
const labelsByType = new Map<number, string>(
  Object.entries(recordTypes).map(([name, number]) => [number, name]),
);
export function DnsDetails({
  observations,
  compare,
}: {
  observations: DnsObservation[];
  compare: boolean;
}) {
  return (
    <>
      <p className="method">
        These are public resolver responses. TTL is the remaining lifetime
        reported by the resolver, which may serve cached records.
      </p>
      {compare && (
        <p className="method">
          This compares two resolvers from the NetScope server. Results reflect
          these resolvers and this lookup time.
        </p>
      )}
      <div className={"dns-responses" + (compare ? " dns-comparison" : "")}>
        {observations.map((observation) => {
          const { query, state, observedAt } = observation;
          const source = resolvers[query.resolver];
          const id = query.resolver + "-" + query.type;
          return (
            <section key={id} aria-labelledby={id}>
              <h3 id={id}>
                {query.type} via {source.name}
              </h3>
              <p className="method">
                {query.name} at <time dateTime={observedAt}>{observedAt}</time>
              </p>
              {state === "failed" ? (
                <p className="local-error">
                  {observation.error.message}
                  {observation.error.retryAfterSeconds !== undefined &&
                    " Try again in " +
                      observation.error.retryAfterSeconds +
                      " seconds."}
                </p>
              ) : (
                <>
                  <ResultFacts
                    items={[
                      ["DNS response", observation.responseCode],
                      [
                        "Authenticated data (AD)",
                        observation.flags.authenticated === undefined
                          ? "Unavailable"
                          : observation.flags.authenticated
                            ? "Set"
                            : "Clear",
                      ],
                      [
                        "Checking disabled (CD)",
                        observation.flags.checkingDisabled === undefined
                          ? "Unavailable"
                          : observation.flags.checkingDisabled
                            ? "Set"
                            : "Clear",
                      ],
                    ]}
                  />
                  {state === "empty" && (
                    <p>No {query.type} records were returned.</p>
                  )}
                  {state === "nxdomain" && (
                    <p>The resolver reported that this name does not exist.</p>
                  )}
                  {state === "truncated" && (
                    <p>
                      The resolver marked its response as truncated. Some
                      records may be missing.
                    </p>
                  )}
                  {observation.records.length > 0 && (
                    <ResultTable
                      label={query.type + " records from " + source.name}
                      headers={["Name", "Type", "TTL (s)", "Data"]}
                      rows={observation.records.map((record) => [
                        record.name,
                        labelsByType.get(record.type) ?? "TYPE" + record.type,
                        String(record.ttl),
                        record.value,
                      ])}
                    />
                  )}
                </>
              )}
              <a className="text-link" href={source.url}>
                Resolver documentation
              </a>
            </section>
          );
        })}
      </div>
    </>
  );
}

export function RegistrationDetails({
  data,
  sources,
}: {
  data: Extract<RdapResult, { data: unknown }>["data"];
  sources: RdapResult["sources"];
}) {
  const { kind, query, record } = data;
  return (
    <>
      <p>RDAP lookup for {query}</p>
      {record ? (
        <>
          <ResultFacts
            items={[
              ...record.fields.map(
                ({ label, value }) => [label, value] as const,
              ),
              [
                "Registration status",
                record.statuses.join(", ") || "Not returned",
              ],
              ...(kind === "domain"
                ? [
                    [
                      "Nameservers",
                      record.nameservers.join(", ") || "Not returned",
                    ] as const,
                  ]
                : []),
            ]}
          />
          {record.events.length > 0 ? (
            <ResultTable
              label="Registration events"
              headers={["Event", "Registry time"]}
              rows={record.events.map((event) => [event.action, event.date])}
            />
          ) : (
            <p>No registration events were returned.</p>
          )}
        </>
      ) : (
        <p>The authoritative registry returned no registration record.</p>
      )}
      {sources
        ?.filter((source) => source.url)
        .map((source) => (
          <a className="text-link" key={source.name} href={source.url}>
            Source and terms for {source.name}
          </a>
        ))}
    </>
  );
}
