"use client";

// P2.18 (DEC-053) : une source en échec au-delà du seuil bascule sur « dernier snapshot
// connu », avec la date. Filet de sécurité visible, jamais des données périmées affichées
// comme fraîches.

import { useQuery } from "@tanstack/react-query";
import { fetchDataSourcesStatus } from "@/lib/api";

function formatDate(iso: string | null): string {
  if (!iso) return "jamais";
  return new Date(iso).toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" });
}

export function DegradedSourcesBanner({ tenantId }: { tenantId: string }) {
  const { data } = useQuery({
    queryKey: ["data-sources-status", tenantId],
    queryFn: () => fetchDataSourcesStatus(tenantId),
    refetchInterval: 60_000,
  });
  const degraded = (data?.sources ?? []).filter((s) => s.degraded);
  if (degraded.length === 0) return null;

  return (
    <div role="alert" className="rounded border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">
      <strong>Mode dégradé :</strong> {degraded.length} source(s) en échec. Leurs données ne sont plus
      rafraîchies ; elles restent affichées telles qu&apos;au dernier scan réussi.
      <ul className="mt-2 list-disc pl-5">
        {degraded.map((s) => (
          <li key={s.source}>
            <span className="font-medium">{s.source}</span> : dernier scan réussi le{" "}
            {formatDate(s.last_successful_sync)}
            {s.fallback_snapshot ? (
              <>
                {" "}
                — dernier snapshot connu du {formatDate(s.fallback_snapshot.taken_at)} (
                {s.fallback_snapshot.nodes_of_source} nœuds de cette source)
              </>
            ) : (
              <> — aucun snapshot disponible</>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}
