import { useEffect, useRef, useState } from "react";
import type { DragEvent } from "react";
import type { ApiClient } from "../session";
import { formatBytes, isValidArtifactFile, uploadArtifact } from "../api/workspace";
import { IconUpload } from "./Icons";

const MAX_TOTAL_BYTES = 512 * 1024 * 1024;

export function ImportModal({
  api,
  open,
  onClose,
  onImported,
}: {
  api: ApiClient;
  open: boolean;
  onClose: () => void;
  onImported: () => void;
}) {
  const [files, setFiles] = useState<File[]>([]);
  const [dragOver, setDragOver] = useState(false);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!open) {
      setFiles([]);
      setDragOver(false);
      setProgress(null);
      setError(null);
      return;
    }
    const previous = document.activeElement as HTMLElement | null;
    dialogRef.current?.focus();

    function handleKey(event: KeyboardEvent) {
      if (event.key === "Escape" && !busy) {
        onClose();
        return;
      }
      if (event.key === "Tab" && dialogRef.current) {
        const focusable = dialogRef.current.querySelectorAll<HTMLElement>(
          'button:not([disabled]), input:not([disabled]), [tabindex]:not([tabindex="-1"])',
        );
        if (focusable.length === 0) return;
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (event.shiftKey && document.activeElement === first) {
          event.preventDefault();
          last.focus();
        } else if (!event.shiftKey && document.activeElement === last) {
          event.preventDefault();
          first.focus();
        }
      }
    }
    window.addEventListener("keydown", handleKey);
    return () => {
      window.removeEventListener("keydown", handleKey);
      previous?.focus();
    };
  }, [open, busy, onClose]);

  if (!open) return null;

  function addFiles(incoming: FileList | File[]) {
    const next = [...files];
    let localError: string | null = null;
    for (const file of Array.from(incoming)) {
      const reason = isValidArtifactFile(file);
      if (reason) {
        localError = `${file.name}: ${reason}`;
        continue;
      }
      if (!next.includes(file)) {
        next.push(file);
      }
    }
    const total = next.reduce((acc, item) => acc + item.size, 0);
    if (total > MAX_TOTAL_BYTES) {
      setError("Total batch size exceeds 512 MB limit.");
      return;
    }
    setError(localError);
    setFiles(next);
  }

  function handleDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    setDragOver(false);
    if (event.dataTransfer?.files?.length) {
      addFiles(event.dataTransfer.files);
    }
  }

  async function submit() {
    if (files.length === 0) return;
    setBusy(true);
    setError(null);
    const failures: string[] = [];
    let importedCount = 0;
    try {
      for (let idx = 0; idx < files.length; idx += 1) {
        const file = files[idx];
        setProgress(`Importing ${idx + 1}/${files.length}: ${file.name}`);
        try {
          await uploadArtifact(api, file);
          importedCount += 1;
        } catch (exc) {
          failures.push(`${file.name}: ${exc instanceof Error ? exc.message : String(exc)}`);
        }
      }
      if (importedCount > 0) {
        onImported();
      }
      if (failures.length > 0) {
        setError(failures.join(" · "));
        setProgress(importedCount > 0 ? `Imported ${importedCount} file(s).` : null);
      } else {
        onClose();
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={(event) => {
        if (event.target === event.currentTarget && !busy) onClose();
      }}
    >
      <div
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="import-modal-title"
        tabIndex={-1}
        ref={dialogRef}
      >
        <div className="panel-header">
          <h2 id="import-modal-title" className="panel-title">
            Import Android Artifacts
          </h2>
          <button type="button" className="btn btn-ghost btn-sm" onClick={onClose} disabled={busy}>
            Close
          </button>
        </div>
        <div className="panel-body">
          <div
            className={`dropzone ${dragOver ? "drag-over" : ""}`}
            onDragOver={(e) => {
              e.preventDefault();
              setDragOver(true);
            }}
            onDragLeave={() => setDragOver(false)}
            onDrop={handleDrop}
            onClick={() => inputRef.current?.click()}
            role="button"
            tabIndex={0}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                inputRef.current?.click();
              }
            }}
          >
            <IconUpload />
            <p className="cell-primary">Drop .apk, .apks, .xapk, or .apkm files here</p>
            <p className="cell-secondary">or click to browse local storage (exact bytes preserved)</p>
            <input
              ref={inputRef}
              type="file"
              className="sr-only"
              multiple
              accept=".apk,.apks,.xapk,.apkm"
              onChange={(e) => {
                if (e.target.files) addFiles(e.target.files);
                e.target.value = "";
              }}
            />
          </div>

          {files.length > 0 ? (
            <ul className="file-list">
              {files.map((file, idx) => (
                <li key={`${file.name}-${idx}`}>
                  <span className="mono">{file.name}</span>
                  <span className="toolbar-group">
                    <span className="cell-secondary tabular">{formatBytes(file.size)}</span>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      disabled={busy}
                      onClick={() => setFiles((prev) => prev.filter((_, i) => i !== idx))}
                    >
                      Remove
                    </button>
                  </span>
                </li>
              ))}
            </ul>
          ) : null}

          {progress ? <div className="banner banner-info">{progress}</div> : null}
          {error ? <div className="banner banner-err">{error}</div> : null}
        </div>
        <div className="panel-header">
          <span className="cell-secondary">{files.length} file(s) selected</span>
          <div className="toolbar-group">
            <button type="button" className="btn" onClick={onClose} disabled={busy}>
              Cancel
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={submit}
              disabled={busy || files.length === 0}
            >
              {busy ? "Importing..." : "Import"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
