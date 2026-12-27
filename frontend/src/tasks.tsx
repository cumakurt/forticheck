import React, { useMemo, useState } from "react";
import { ChevronRight } from "lucide-react";
import { CardHeading } from "./marks";
import { Task, Translate, api } from "./shared";

export function TasksPage({
  tasks,
  devices,
  t,
  labels,
  errors,
  readonly,
  onError,
  onSaved,
}: {
  tasks: Task[];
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
  const [device, setDevice] = useState("");
  const [query, setQuery] = useState("");
  const [editing, setEditing] = useState<number | null>(null);
  const [owner, setOwner] = useState("");
  const [nextStatus, setNextStatus] = useState("open");
  const [due, setDue] = useState("");
  const [busy, setBusy] = useState(false);
  const names = useMemo(
    () => Object.fromEntries(devices.map((item) => [item.id, item.name])),
    [devices],
  );
  const visible = useMemo(
    () =>
      tasks.filter((task) => {
        const hay = [task.ref, task.kind, task.owner, names[task.device] || ""]
          .join(" ")
          .toLowerCase();
        return (
          (!status || task.status === status) &&
          (!lateOnly || task.late) &&
          (!device || String(task.device) === device) &&
          hay.includes(query.trim().toLowerCase())
        );
      }),
    [tasks, status, lateOnly, device, query, names],
  );
  const counts = useMemo(() => {
    const result: Record<string, number> = { open: 0, progress: 0, closed: 0, absent: 0, late: 0 };
    for (const task of tasks) {
      result[task.status] = (result[task.status] || 0) + 1;
      if (task.late) result.late += 1;
    }
    return result;
  }, [tasks]);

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

  function exportCsv() {
    const rows = [
      ["id", "device", "reference", "kind", "owner", "status", "due", "age", "late", "version"],
      ...visible.map((task) => [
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

  return (
    <section className="card">
      <div className="row">
        <CardHeading mark="tasks">
          {t("Görevler", "Tasks")} · {visible.length} / {tasks.length}
        </CardHeading>
        <button type="button" className="plain" onClick={exportCsv}>
          CSV
        </button>
      </div>
      <div className="inspect-stats compact">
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
        <select value={device} onChange={(event) => setDevice(event.target.value)}>
          <option value="">{t("Tüm cihazlar", "All devices")}</option>
          {devices.map((item) => (
            <option key={item.id} value={item.id}>
              {item.name}
            </option>
          ))}
        </select>
        <label className="check">
          <input
            type="checkbox"
            checked={lateOnly}
            onChange={(event) => setLateOnly(event.target.checked)}
          />
          {t("Yalnızca gecikmiş", "Overdue only")}
        </label>
      </div>
      <div className="scroll">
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
                <tr>
                  <td>{task.id}</td>
                  <td>{names[task.device] || "—"}</td>
                  <td>{task.ref}</td>
                  <td>{labels[task.kind] || task.kind}</td>
                  <td>{task.owner || "—"}</td>
                  <td>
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
                  <td>{task.due || "—"}</td>
                  <td>{task.age}</td>
                  <td>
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
      <p className="muted">
        {t(
          "Görevler cihaz bazında bulgu ve politika kayıtlarından üretilir; aynı kaydın tekrar görülmesi görevi yeniden açar.",
          "Tasks are generated per device from findings and policy records; seeing the same record again reopens the task.",
        )}
      </p>
    </section>
  );
}
