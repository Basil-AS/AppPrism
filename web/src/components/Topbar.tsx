import { IconMoon, IconSun, IconUpload } from "./Icons";

export function Topbar({
  title,
  subtitle,
  theme,
  onToggleTheme,
  onOpenImport,
}: {
  title: string;
  subtitle?: string;
  theme: "light" | "dark";
  onToggleTheme: () => void;
  onOpenImport: () => void;
}) {
  return (
    <header className="topbar">
      <div className="topbar-title-group">
        <h1 className="topbar-title">{title}</h1>
        {subtitle ? <span className="topbar-sub">{subtitle}</span> : null}
      </div>
      <div className="topbar-actions">
        <button
          type="button"
          className="btn btn-ghost"
          onClick={onToggleTheme}
          aria-label={`Switch to ${theme === "light" ? "dark" : "light"} theme`}
        >
          {theme === "light" ? <IconMoon /> : <IconSun />}
          <span>{theme === "light" ? "Dark" : "Light"}</span>
        </button>
        <button type="button" className="btn btn-primary" onClick={onOpenImport}>
          <IconUpload />
          <span>Import APK / Bundle</span>
        </button>
      </div>
    </header>
  );
}
