import React from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import "./index.css";

const el = document.getElementById("root");
if (!el) {
  // A blank window with no diagnostic is undebuggable on-device; fail loud.
  document.body.textContent = "AegisTor failed to start: #root element missing.";
  throw new Error("AegisTor: #root element missing");
}
createRoot(el).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
