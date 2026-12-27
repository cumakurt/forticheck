import { useEffect, useState } from "react";
import { CardHeading } from "./marks";
import { Translate, api, stamp } from "./shared";

type AuditRow = { id: number; actor: string; event: string; target: string; occurred: string };

export function AuditPage({
  t,
  errors,
  onError,
}: {
  t: Translate;
  errors: Record<string, string>;
  onError: (message: string) => void;
}) {
  const [rows, setRows] = useState<AuditRow[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [actor, setActor] = useState("");
  const [event, setEvent] = useState("");
  const [query, setQuery] = useState("");
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [loading, setLoading] = useState(false);
  const limit = 100;

  async function load(nextOffset = offset) {
    setLoading(true);
    try {
      const params = new URLSearchParams({ offset: String(nextOffset), limit: String(limit) });
      if (actor.trim()) params.set("actor", actor.trim());
      if (event.trim()) params.set("event", event.trim());
      if (query.trim()) params.set("q", query.trim());
      if (start) params.set("start", start);
      if (end) params.set("end", end);
      const result = await api<{rows:AuditRow[];total:number}>("audit?" + params.toString());
      setRows(result.rows);
      setTotal(result.total);
      setOffset(nextOffset);
    } catch (error) {
      onError(errors[(error as Error).message] || t("Denetim kaydı yüklenemedi.", "Could not load audit log."));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load(0);
  }, []);

  function exportCsv() {
    const csv = [
      ["occurred", "actor", "event", "target"],
      ...rows.map((row) => [row.occurred, row.actor, row.event, row.target]),
    ]
      .map((row) => row.map((value) => '"' + String(value).replaceAll('"', '""') + '"').join(","))
      .join("\n");
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = "forticheck-audit.csv";
    link.click();
    URL.revokeObjectURL(url);
  }

  return (
    <section className="card">
      <div className="row">
        <CardHeading mark="audit">
          {t("Denetim kaydı", "Audit log")} · {total}
        </CardHeading>
        <button type="button" className="plain" onClick={exportCsv}>
          CSV
        </button>
      </div>
      <form
        className="toolbar"
        onSubmit={(form) => {
          form.preventDefault();
          void load(0);
        }}
      >
        <input
          placeholder={t("Kullanıcı", "Actor")}
          value={actor}
          onChange={(input) => setActor(input.target.value)}
        />
        <input
          placeholder={t("Olay", "Event")}
          value={event}
          onChange={(input) => setEvent(input.target.value)}
        />
        <input
          placeholder={t("Hedef veya metin", "Target or text")}
          value={query}
          onChange={(input) => setQuery(input.target.value)}
        />
        <input
          type="date"
          aria-label={t("Başlangıç", "Start")}
          value={start}
          onChange={(input) => setStart(input.target.value)}
        />
        <input
          type="date"
          aria-label={t("Bitiş", "End")}
          value={end}
          onChange={(input) => setEnd(input.target.value)}
        />
        <button type="submit" disabled={loading}>
          {t("Filtrele", "Filter")}
        </button>
        <button
          type="button"
          className="plain"
          onClick={() => {
            setActor("");
            setEvent("");
            setQuery("");
            setStart("");
            setEnd("");
            setTimeout(() => void load(0), 0);
          }}
        >
          {t("Sıfırla", "Reset")}
        </button>
      </form>
      <div className="scroll">
        <table>
          <thead>
            <tr>
              <th>UTC</th>
              <th>{t("Kullanıcı", "Actor")}</th>
              <th>{t("Olay", "Event")}</th>
              <th>{t("Hedef", "Target")}</th>
            </tr>
          </thead>
          <tbody>
            {!rows.length && (
              <tr>
                <td colSpan={4}>{t("Kayıt yok.", "No events.")}</td>
              </tr>
            )}
            {rows.map((row) => (
              <tr key={row.id}>
                <td>{stamp(row.occurred)}</td>
                <td>{row.actor}</td>
                <td>{row.event}</td>
                <td>{row.target}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="toolbar">
        <button
          type="button"
          className="plain"
          disabled={offset <= 0 || loading}
          onClick={() => void load(Math.max(0, offset - limit))}
        >
          {t("Önceki", "Previous")}
        </button>
        <small>
          {Math.floor(offset / limit) + 1} / {Math.max(1, Math.ceil(total / limit))}
        </small>
        <button
          type="button"
          className="plain"
          disabled={offset + limit >= total || loading}
          onClick={() => void load(offset + limit)}
        >
          {t("Sonraki", "Next")}
        </button>
      </div>
    </section>
  );
}
