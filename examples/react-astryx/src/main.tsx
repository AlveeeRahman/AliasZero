// Import order matters: it maps to the cascade layers Astryx uses.
import "@astryxdesign/core/reset.css";
import "@astryxdesign/core/astryx.css";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App endpoint={import.meta.env.VITE_CONTACT_ENDPOINT ?? "/api/contact"} />
  </StrictMode>,
);
