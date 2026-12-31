import { Navigate, Route, Routes, useParams } from "react-router-dom";
import { Shell } from "./components/Shell";
import { HubProvider } from "./hooks/useHub";
import { Dossier } from "./pages/Dossier";
import { Launch } from "./pages/Launch";
import { LiveJob } from "./pages/LiveJob";
import { SettingsPage } from "./pages/Settings";

export default function App() {
  return (
    <HubProvider>
      <Shell>
        <Routes>
          <Route path="/" element={<Launch />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="/jobs/:jobId" element={<LiveJob />} />
          <Route path="/runs/:runId/ops" element={<OldWorklistLink />} />
          <Route path="/runs/:runId/:tab?" element={<Dossier />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Shell>
    </HubProvider>
  );
}

/** The worklist used to live at /ops. */
function OldWorklistLink() {
  const { runId = "" } = useParams();
  return <Navigate to={`/runs/${encodeURIComponent(runId)}/worklist`} replace />;
}
