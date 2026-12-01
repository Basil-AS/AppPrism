export function App() {
  return (
    <main className="workspace">
      <header className="workspace-bar">
        <span className="wordmark">AppPrism</span>
        <span className="local-status">Local session</span>
      </header>
      <section className="library" aria-labelledby="library-title">
        <h1 id="library-title">Application library</h1>
        <div className="library-empty">
          <strong>No applications in this workspace</strong>
          <p>APK import will be available after the local catalog is enabled.</p>
        </div>
      </section>
    </main>
  );
}
