import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { createApiClient } from "./session";
import "./style.css";

const root = document.getElementById("root");

if (!root) {
  throw new Error("Missing browser UI root");
}

const appRoot = createRoot(root);
const api = createApiClient(window.location.origin);
const bootstrapPromise = api.bootstrap(window.location.href, (cleanUrl) => {
  window.history.replaceState(null, "", cleanUrl);
});

appRoot.render(
  <StrictMode>
    <App sessionStatus="starting" />
  </StrictMode>,
);

void bootstrapPromise.then(
    () => {
      appRoot.render(
        <StrictMode>
        <App api={api} sessionStatus="ready" />
        </StrictMode>,
      );
    },
    () => {
      appRoot.render(
        <StrictMode>
        <App api={api} sessionStatus="unavailable" />
        </StrictMode>,
      );
    },
  );
