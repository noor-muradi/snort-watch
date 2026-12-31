import { useEffect, useState } from "react";
import { ipInfoFields, isPublicIp } from "./ip-detail.js";

function IpDetailPage({ ip, onBack }) {
  const [data, setData] = useState(null);
  const [status, setStatus] = useState("loading");
  const [error, setError] = useState("");

  useEffect(() => {
    if (!isPublicIp(ip)) {
      setStatus("error");
      setError("Only public IP addresses can be looked up.");
      return undefined;
    }

    const controller = new AbortController();
    async function loadIpInfo() {
      setStatus("loading");
      setError("");
      try {
        const response = await fetch(
          `https://ipinfo.io/${encodeURIComponent(ip)}/json`,
          { signal: controller.signal },
        );
        const payload = await response.json();
        if (!response.ok || payload.error) {
          throw new Error(
            payload.error?.message ??
              payload.error ??
              `IPinfo request failed (${response.status}).`,
          );
        }
        setData(payload);
        setStatus("loaded");
      } catch (loadError) {
        if (loadError.name === "AbortError") return;
        setError(loadError.message);
        setStatus("error");
      }
    }

    void loadIpInfo();
    return () => controller.abort();
  }, [ip]);

  const fields = data ? ipInfoFields(data) : [];

  return (
    <section className="ip-detail-panel">
      <a className="ip-back-link" href="/" onClick={onBack}>
        ← Back to alerts
      </a>
      <div className="ip-detail-heading">
        <p className="eyebrow">PUBLIC IP LOOKUP</p>
        <h2>{ip}</h2>
        <p>IP information provided by <a href="https://ipinfo.io/" target="_blank" rel="noreferrer">IPinfo</a>.</p>
      </div>
      {status === "loading" && (
        <p className="ip-detail-message" role="status">Loading IP details…</p>
      )}
      {status === "error" && (
        <div className="notice notice-error" role="alert">
          <strong>Could not load IP details</strong>
          <span>{error}</span>
        </div>
      )}
      {status === "loaded" && (
        <section className="ip-detail-section" aria-labelledby="ip-location-heading">
          <h3 id="ip-location-heading">IP location</h3>
          <dl className="ip-detail-grid">
            {fields.map(({ label, value }) => (
              <div className="ip-detail-field" key={label}>
                <dt>{label}</dt>
                <dd>{value ?? "Not provided"}</dd>
              </div>
            ))}
          </dl>
        </section>
      )}
    </section>
  );
}

export default IpDetailPage;
