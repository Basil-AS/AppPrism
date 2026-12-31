import type { JobItem } from "../api/types";
import { formatShortDate } from "../api/workspace";
import { JobStatusBadge } from "../components/Badge";

export function QueuePage({
  jobs,
  loading,
  error,
  onCancel,
  onOpenRun,
  onRefresh,
}: {
  jobs: JobItem[];
  loading: boolean;
  error: string | null;
  onCancel: (jobId: string) => void;
  onOpenRun: (runId: string) => void;
  onRefresh: () => void;
}) {
  return (
    <section className="panel">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Analysis Queue</h2>
          <span className="cell-secondary">
            Background jobs update automatically while queued or running.
          </span>
        </div>
        <button type="button" className="btn btn-sm" onClick={onRefresh} disabled={loading}>
          Refresh
        </button>
      </div>
      {error ? <div className="banner banner-err">{error}</div> : null}

      {jobs.length === 0 ? (
        <div className="empty-state">
          <h3>No jobs recorded yet</h3>
          <p>Queue an analysis from the Library or Sources page to track execution here.</p>
        </div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Status</th>
                <th>Artifact SHA-256</th>
                <th>Created</th>
                <th>Finished</th>
                <th>Detail</th>
                <th className="text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {jobs.map((job) => (
                <tr key={job.id}>
                  <td>
                    <JobStatusBadge status={job.status} />
                  </td>
                  <td className="mono">{job.artifact_sha256.slice(0, 16)}…</td>
                  <td>{formatShortDate(job.created_at)}</td>
                  <td>{formatShortDate(job.finished_at)}</td>
                  <td className="cell-secondary">{job.reason ?? (job.require_container ? "container required" : "—")}</td>
                  <td className="text-right">
                    <div className="cell-actions">
                      {job.run_id ? (
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          onClick={() => onOpenRun(job.run_id!)}
                        >
                          Open report
                        </button>
                      ) : null}
                      {job.status === "queued" || job.status === "running" ? (
                        <button
                          type="button"
                          className="btn btn-danger btn-sm"
                          onClick={() => onCancel(job.id)}
                        >
                          Cancel
                        </button>
                      ) : null}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
