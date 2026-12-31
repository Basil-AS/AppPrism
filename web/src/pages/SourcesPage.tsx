import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import type { ApiClient } from "../session";
import type { FdroidAppItem, FdroidVersionItem } from "../api/types";
import {
  downloadFdroidVersion,
  formatBytes,
  loadFdroidVersions,
  searchFdroid,
} from "../api/workspace";
import { Badge } from "../components/Badge";

export function SourcesPage({
  api,
  onImported,
}: {
  api: ApiClient;
  onImported: (sha256: string, autoAnalyze: boolean) => void;
}) {
  const [query, setQuery] = useState("");
  const [includeArchive, setIncludeArchive] = useState(false);
  const [searching, setSearching] = useState(false);
  const [apps, setApps] = useState<FdroidAppItem[]>([]);
  const [selectedPkg, setSelectedPkg] = useState<string | null>(null);
  const [versionsLoading, setVersionsLoading] = useState(false);
  const [versions, setVersions] = useState<FdroidVersionItem[]>([]);
  const [downloadingCode, setDownloadingCode] = useState<number | null>(null);
  const [autoAnalyze, setAutoAnalyze] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<string | null>(null);

  const searchAbortRef = useRef<AbortController | null>(null);
  const versionsAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      searchAbortRef.current?.abort();
      versionsAbortRef.current?.abort();
    };
  }, []);

  async function handleSearch(event: FormEvent) {
    event.preventDefault();
    const trimmed = query.trim();
    if (!trimmed) return;
    searchAbortRef.current?.abort();
    const controller = new AbortController();
    searchAbortRef.current = controller;
    setSearching(true);
    setError(null);
    setStatus(null);
    setSelectedPkg(null);
    setVersions([]);
    try {
      const results = await searchFdroid(api, trimmed, includeArchive, controller.signal);
      setApps(results);
      if (results.length === 0) {
        setStatus("No matching F-Droid packages found.");
      }
    } catch (exc) {
      if ((exc as Error)?.name !== "AbortError") {
        setError(exc instanceof Error ? exc.message : String(exc));
      }
    } finally {
      setSearching(false);
    }
  }

  async function handleSelectApp(packageName: string) {
    versionsAbortRef.current?.abort();
    const controller = new AbortController();
    versionsAbortRef.current = controller;
    setSelectedPkg(packageName);
    setVersions([]);
    setVersionsLoading(true);
    setError(null);
    try {
      const list = await loadFdroidVersions(
        api,
        packageName,
        includeArchive,
        controller.signal,
      );
      setVersions(list);
    } catch (exc) {
      if ((exc as Error)?.name !== "AbortError") {
        setError(exc instanceof Error ? exc.message : String(exc));
      }
    } finally {
      setVersionsLoading(false);
    }
  }

  async function handleDownload(pkg: string, versionCode: number) {
    setDownloadingCode(versionCode);
    setError(null);
    setStatus(null);
    try {
      const item = await downloadFdroidVersion(api, pkg, versionCode, includeArchive);
      setStatus(`Imported ${pkg} (code ${versionCode}) into the local library.`);
      onImported(item.sha256, autoAnalyze);
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : String(exc));
    } finally {
      setDownloadingCode(null);
    }
  }

  return (
    <>
      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">F-Droid Signed Repository</h2>
            <span className="cell-secondary">
              Index signatures are verified via OpenSSL CMS before any package metadata is trusted.
            </span>
          </div>
          <label className="toolbar-group cell-secondary">
            <input
              type="checkbox"
              checked={includeArchive}
              onChange={(e) => setIncludeArchive(e.target.checked)}
            />
            <span>Include archive index</span>
          </label>
        </div>
        <div className="panel-body">
          <form className="toolbar" onSubmit={handleSearch}>
            <div className="toolbar-group">
              <input
                type="search"
                className="input search-input"
                placeholder="Search F-Droid apps or package IDs..."
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                aria-label="Search F-Droid"
              />
              <button
                type="submit"
                className="btn btn-primary"
                disabled={searching || !query.trim()}
              >
                {searching ? "Searching..." : "Search"}
              </button>
            </div>
            <label className="toolbar-group cell-secondary">
              <input
                type="checkbox"
                checked={autoAnalyze}
                onChange={(e) => setAutoAnalyze(e.target.checked)}
              />
              <span>Queue analysis after import</span>
            </label>
          </form>
        </div>
      </section>

      {error ? <div className="banner banner-err">{error}</div> : null}
      {status ? <div className="banner banner-info">{status}</div> : null}

      <div className="two-col">
        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Results ({apps.length})</h2>
          </div>
          {apps.length === 0 ? (
            <div className="empty-state">
              <p>Search above to browse signed F-Droid packages.</p>
            </div>
          ) : (
            <div className="table-wrap">
              <table>
                <tbody>
                  {apps.map((app) => (
                    <tr key={app.package_name}>
                      <td>
                        <div className="cell-primary">{app.name}</div>
                        <div className="cell-secondary mono">{app.package_name}</div>
                        {app.summary ? <div className="cell-secondary">{app.summary}</div> : null}
                      </td>
                      <td className="text-right">
                        <div className="cell-actions">
                          <Badge>{app.version_count} ver</Badge>
                          <button
                            type="button"
                            className={`btn btn-sm ${
                              selectedPkg === app.package_name ? "btn-primary" : ""
                            }`}
                            onClick={() => handleSelectApp(app.package_name)}
                          >
                            Versions
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">
              {selectedPkg ? `Versions — ${selectedPkg}` : "Versions"}
            </h2>
          </div>
          {!selectedPkg ? (
            <div className="empty-state">
              <p>Select a package to inspect available APK versions.</p>
            </div>
          ) : versionsLoading ? (
            <div className="empty-state">
              <p>Loading versions...</p>
            </div>
          ) : versions.length === 0 ? (
            <div className="empty-state">
              <p>No versions available in the active index.</p>
            </div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Version</th>
                    <th>Size</th>
                    <th className="text-right">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {versions.map((ver) => (
                    <tr key={ver.version_code}>
                      <td>
                        <div className="cell-primary">{ver.version_name ?? "—"}</div>
                        <div className="cell-secondary tabular">
                          code {ver.version_code} · {ver.sha256.slice(0, 10)}…
                        </div>
                      </td>
                      <td className="tabular">{formatBytes(ver.size)}</td>
                      <td className="text-right">
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          disabled={downloadingCode === ver.version_code}
                          onClick={() => handleDownload(selectedPkg, ver.version_code)}
                        >
                          {downloadingCode === ver.version_code ? "Importing..." : "Import"}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </>
  );
}
