import "./index.css";
import "./i18n";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./app";
import { createQueryClient } from "./lib/query-client";
import { applyTheme, getStoredTheme } from "./lib/theme";
import { createAppRouter } from "./router";

applyTheme(getStoredTheme());

const queryClient = createQueryClient();
const router = createAppRouter({ queryClient });

const rootElement = document.getElementById("root");
if (!rootElement) throw new Error("#root element missing");

createRoot(rootElement).render(
  <StrictMode>
    <App router={router} queryClient={queryClient} />
  </StrictMode>,
);
