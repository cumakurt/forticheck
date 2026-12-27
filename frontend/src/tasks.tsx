type TaskPage = { rows: Task[]; total: number; matched: number };
import React, { useEffect, useMemo, useState } from "react";
import { ChevronRight } from "lucide-react";
import { CardHeading } from "./marks";
import { Task, Translate, api } from "./shared";

export function TasksPage({
  counts,
  device,
  devices,
  t,
  labels,
  errors,
  readonly,
  onError,
  onSaved,
}: {
  counts: Record<string, number>;
  device: string;
  devices: { id: number; name: string }[];
  t: Translate;
  labels: Record<string, string>;
  errors: Record<string, string>;
  readonly: boolean;
  onError: (message: string) => void;
  onSaved: () => void;
}) {
  const [status, setStatus] = useState("");
  const [lateOnly, setLateOnly] = useState(false);

  const [query, setQuery] = useState("");
  const [editing, setEditing] = useState<number | null>(null);
  const [owner, setOwner] = useState("");
  const [nextStatus, setNextStatus] = useState("open");
  const [due, setDue] = useState("");
  const [busy, setBusy] = useState(false);
  const names = useMemo(() => Object.fromEntries(devices.map((item) => [item.id, item.name])), [devices]);
  const [page, setPage] = useState(0);
  const [result, setResult] = useState<TaskPage>({ rows: [], total: 0, matched: 0 });
  const visible = result.rows;
  const pageSize = 50;
  const params = new URLSearchParams({ status, late: String(lateOnly), q: query });
  if (device) params.set("device", device);
  const filters = params.toString();
  useEffect(() => {
    setPage(0);
    setEditing(null);
  }, [filters]);
  useEffect(() => {
    let stale = false;
    const timer = setTimeout(() => {
      api<TaskPage>("tasks?" + filters + "&offset=" + page * pageSize + "&limit=" + pageSize)
        .then((value) => {
          if (stale) return;
          if (page > 0 && !value.rows.length) setPage(0);
          else setResult(value);
        })
        .catch(() => {
          if (!stale) onError(t("Görevler yüklenemedi.", "Could not load tasks."));
        });
    }, 150);
    return () => {
      clearTimeout(timer);
      stale = true;
    };
  }, [filters, page, devices]);

  function editTask(task: Task) {
    setEditing(task.id);
    setOwner(task.owner || "");
    setNextStatus(task.status === "absent" ? "open" : task.status);
    setDue(task.due && task.due !== "None" ? task.due : "");
  }

  async function save(task: Task) {
    setBusy(true);
    try {
      await api("tasks/" + task.id, "PUT", {
        owner,
        status: nextStatus,
        due: due || null,
        version: task.version,
      });
      setEditing(null);
      onSaved();
      onError(t("Görev kaydedildi.", "Task saved."));
    } catch (error) {
      onError(errors[(error as Error).message] || t("Görev kaydedilemedi.", "Could not save task."));
    } finally {
      setBusy(false);
    }
  }

  async function exportCsv() {
    const all: Task[] = [];
    try {
      setBusy(true);
      while (true) {
        const batch = await api<TaskPage>("tasks?" + filters + "&offset=" + all.length + "&limit=500");
        all.push(...batch.rows);
        if (!batch.rows.length || all.length >= batch.matched) break;
      }
    } catch {
      onError(t("Görevler alınamadı.", "Could not fetch tasks."));
      return;
    } finally {
      setBusy(false);
    }

    const rows = [
      ["id", "device", "reference", "kind", "owner", "status", "due", "age", "late", "version"],
      ...all.map((task) => [
        task.id,
        names[task.device] || String(task.device),
        task.ref,
        task.kind,
        task.owner,
        task.status,
        task.due || "",
        task.age,
        task.late ? "1" : "0",
        task.version,
      ]),
    ];
    const csv = rows
      .map((row) => row.map((value) => '"' + String(value).replaceAll('"', '""') + '"').join(","))
      .join("\n");
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = "forticheck-tasks.csv";
    link.click();
    URL.revokeObjectURL(url);
  }

  function showPage(next: number) {
    setPage(next);
    document.getElementById("task-list")?.scrollIntoView();
  }
  const pager = (
    <div className="pager">
      <button className="plain" disabled={!page} onClick={() => showPage(page - 1)}>
        {t("Önceki", "Previous")}
      </button>
      <span>
        {page + 1} / {Math.max(1, Math.ceil(result.matched / pageSize))}
      </span>
      <button
        className="plain"
        disabled={(page + 1) * pageSize >= result.matched}
        onClick={() => showPage(page + 1)}
      >
        {t("Sonraki", "Next")}
      </button>
    </div>
  );
  return (
    <section id="task-list" className="card">
      <div className="row">
        <CardHeading mark="tasks">
          {t("Görevler", "Tasks")} · {result.matched} / {result.total}
        </CardHeading>
        <button type="button" className="plain" disabled={busy} onClick={exportCsv}>
          CSV
        </button>
      </div>
      <div className="inspect-stats compact task-stats">
        <div className="inspect-stat">
          <small>{labels.open}</small>
          <strong>{counts.open || 0}</strong>
        </div>
        <div className="inspect-stat">
          <small>{labels.progress}</small>
          <strong>{counts.progress || 0}</strong>
        </div>
        <div className="inspect-stat">
          <small>{labels.closed}</small>
          <strong>{counts.closed || 0}</strong>
        </div>
        <div className="inspect-stat">
          <small>{labels.absent}</small>
          <strong>{counts.absent || 0}</strong>
        </div>
        <div className="inspect-stat">
          <small>{labels.late}</small>
          <strong>{counts.late || 0}</strong>
        </div>
      </div>
      <div className="toolbar">
        <input
          placeholder={t("Kayıt, tür veya sahip ara", "Search reference, kind or owner")}
          value={query}
          onChange={(event) => setQuery(event.target.value)}
        />
        <select value={status} onChange={(event) => setStatus(event.target.value)}>
          <option value="">{t("Tüm durumlar", "All statuses")}</option>
          {["open", "progress", "closed", "absent"].map((item) => (
            <option key={item} value={item}>
              {labels[item] || item}
            </option>
          ))}
        </select>
        <label className="check">
          <input type="checkbox" checked={lateOnly} onChange={(event) => setLateOnly(event.target.checked)} />
          {t("Yalnızca gecikmiş", "Overdue only")}
        </label>
      </div>
      {pager}
      <div className="scroll task-table">
        <table>
          <thead>
            <tr>
              {[
                "#",
                t("Cihaz", "Device"),
                t("Kayıt", "Reference"),
                t("Tür", "Kind"),
                t("Sahip", "Owner"),
                t("Durum", "Status"),
                t("Termin", "Due"),
                t("Yaş", "Age"),
                "",
              ].map((heading) => (
                <th key={heading}>{heading}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {!visible.length && (
              <tr>
                <td colSpan={9}>{t("Eşleşen görev yok.", "No matching tasks.")}</td>
              </tr>
            )}
            {visible.map((task) => (
              <React.Fragment key={task.id}>
                <tr className="task-card">
                  <td data-title={t("#", "#")}>{task.id}</td>
                  <td data-title={t("Cihaz", "Device")}>{names[task.device] || "—"}</td>
                  <td data-title={t("Kayıt", "Reference")}>{task.ref}</td>
                  <td data-title={t("Tür", "Kind")}>{labels[task.kind] || task.kind}</td>
                  <td data-title={t("Sahip", "Owner")}>{task.owner || "—"}</td>
                  <td data-title={t("Durum", "Status")}>
                    <span
                      className={
                        "tag " +
                        (task.status === "closed"
                          ? "green"
                          : task.status === "absent"
                            ? ""
                            : task.late
                              ? "red"
                              : "orange")
                      }
                    >
                      {labels[task.status] || task.status}
                    </span>
                  </td>
                  <td data-title={t("Termin", "Due")}>{task.due || "—"}</td>
                  <td data-title={t("Yaş", "Age")}>{task.age}</td>
                  <td data-title={t("", "")}>
                    {!readonly && task.status !== "absent" && (
                      <button type="button" className="plain" onClick={() => editTask(task)}>
                        {t("Düzenle", "Edit")}
                      </button>
                    )}
                  </td>
                </tr>
                {editing === task.id && (
                  <tr>
                    <td colSpan={9}>
                      <form
                        className="task-edit"
                        onSubmit={(event) => {
                          event.preventDefault();
                          void save(task);
                        }}
                      >
                        <label>
                          {t("Sahip", "Owner")}
                          <input
                            name="owner"
                            value={owner}
                            maxLength={100}
                            onChange={(event) => setOwner(event.target.value)}
                          />
                        </label>
                        <label>
                          {t("Durum", "Status")}
                          <select
                            name="status"
                            value={nextStatus}
                            onChange={(event) => setNextStatus(event.target.value)}
                          >
                            {["open", "progress", "closed"].map((item) => (
                              <option key={item} value={item}>
                                {labels[item]}
                              </option>
                            ))}
                          </select>
                        </label>
                        <label>
                          {t("Son tarih", "Due")}
                          <input
                            name="due"
                            type="date"
                            value={due}
                            onChange={(event) => setDue(event.target.value)}
                          />
                        </label>
                        <button type="submit" disabled={busy}>
                          {t("Kaydet", "Save")}
                          <ChevronRight />
                        </button>
                        <button
                          type="button"
                          className="plain"
                          disabled={busy}
                          onClick={() => setEditing(null)}
                        >
                          {t("Vazgeç", "Cancel")}
                        </button>
                      </form>
                    </td>
                  </tr>
                )}
              </React.Fragment>
            ))}
          </tbody>
        </table>
      </div>
      {result.matched > pageSize && pager}
      <p className="muted">
        {t(
          "Görevler cihaz bazında bulgu ve politika kayıtlarından üretilir; aynı kaydın tekrar görülmesi görevi yeniden açar.",
          "Tasks are generated per device from findings and policy records; seeing the same record again reopens the task.",
        )}
      </p>
    </section>
  );
}
