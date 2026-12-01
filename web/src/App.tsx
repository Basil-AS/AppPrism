type SessionStatus = "starting" | "ready" | "unavailable";

export function App({ sessionStatus }: { sessionStatus: SessionStatus }) {
  return (
    <main className="workspace">
      <header className="workspace-bar">
        <span className="wordmark">AppPrism</span>
        <span className="local-status">
          {sessionStatus === "ready"
            ? "Local session"
            : sessionStatus === "starting"
              ? "Starting local session"
              : "Session unavailable"}
        </span>
      </header>
      <section className="library" aria-labelledby="library-title">
        <h1 id="library-title">Application library</h1>
        <div className="library-empty">
          <strong>No applications in this workspace</strong>
          <p>
            {sessionStatus === "unavailable"
              ? "Open AppPrism with the desktop command to start a secure local session."
              : "APK import will be available after the local catalog is enabled."}
          </p>
        </div>
      </section>
    </main>
  );
}
