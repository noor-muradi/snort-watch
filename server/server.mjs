import { createReadStream } from "node:fs";
import { stat } from "node:fs/promises";
import { createServer } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { readAlertRecords } from "./alerts-file.mjs";
import { aggregateAlertLocations, createGeoIpService } from "./geoip.mjs";
import { createMalwareScanService } from "./malware-scans.mjs";
import { proxyRulesApi } from "./rules-api-proxy.mjs";

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const dataPath = path.resolve(
  process.env.SNORT_JSON_LOG ?? path.join(projectRoot, "data", "alerts.jsonl"),
);
const distPath = path.join(projectRoot, "dist");
const port = Number(process.env.PORT ?? 3100);
const host = process.env.HOST ?? "127.0.0.1";
const rulesApiSocket = process.env.RULES_API_SOCKET;
const malwareScanService = createMalwareScanService({
  statePath: path.resolve(
    process.env.MALWARE_SCAN_STATE_PATH ??
      path.join(projectRoot, "data", "malware-scans.json"),
  ),
  scanRoot: process.env.MALWARE_SCAN_ROOT ?? null,
  scanCounterUrl: process.env.MALWARE_SCAN_COUNTER_URL ?? null,
  scanStopUrl: process.env.MALWARE_SCAN_STOP_URL ?? null,
  clamdHost: process.env.CLAMAV_HOST ?? "127.0.0.1",
  clamdPort: Number(process.env.CLAMAV_PORT ?? 3310),
});
const geoIpService = createGeoIpService({
  databasePath:
    process.env.MAXMIND_DATABASE_PATH ??
    path.join(projectRoot, "data", "GeoLite2-City.mmdb"),
  accountId: process.env.MAXMIND_ACCOUNT_ID,
  licenseKey: process.env.MAXMIND_LICENSE_KEY,
});
let geoAlertsCache = null;
const mimeTypes = {
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".ico": "image/x-icon",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
};

function sendJson(response, status, payload) {
  response.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
  });
  response.end(JSON.stringify(payload));
}

async function readJsonBody(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > 64 * 1024) {
      const error = new Error("Request body is too large.");
      error.status = 413;
      throw error;
    }
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    const error = new Error("Request body must be valid JSON.");
    error.status = 400;
    throw error;
  }
}

async function handleMalwareApi(request, response, url) {
  try {
    if (request.method === "GET" && url.pathname === "/api/malware/status") {
      sendJson(response, 200, await malwareScanService.getScannerStatus());
      return;
    }
    if (request.method === "GET" && url.pathname === "/api/malware/scans") {
      const requestedLimit = Number(url.searchParams.get("limit") ?? 100);
      const limit = Number.isInteger(requestedLimit)
        ? Math.min(Math.max(requestedLimit, 1), 200)
        : 100;
      sendJson(response, 200, { scans: await malwareScanService.listScans(limit) });
      return;
    }
    if (request.method === "GET" && url.pathname === "/api/malware/updates") {
      sendJson(response, 200, { updates: await malwareScanService.listUpdates() });
      return;
    }
    const stopMatch = url.pathname.match(
      /^\/api\/malware\/scans\/([0-9a-f-]{36})\/stop$/i,
    );
    if (request.method === "POST" && stopMatch) {
      const body = await readJsonBody(request);
      if (body?.scanId !== stopMatch[1]) {
        const error = new Error("The scan ID in the request does not match the URL.");
        error.status = 400;
        throw error;
      }
      const scan = await malwareScanService.stopScan(stopMatch[1]);
      sendJson(response, 202, { scan });
      return;
    }
    if (request.method === "POST" && url.pathname === "/api/malware/scans") {
      const body = await readJsonBody(request);
      const scan = await malwareScanService.createScan(body.path);
      sendJson(response, 202, { scan });
      return;
    }
    if (request.method === "POST" && url.pathname === "/api/malware/updates") {
      await readJsonBody(request);
      const update = await malwareScanService.requestSignatureUpdate();
      sendJson(response, 202, { update });
      return;
    }
    sendJson(response, 404, { error: "Malware scan API route not found." });
  } catch (error) {
    sendJson(response, error.status ?? 500, { error: error.message });
  }
}

async function serveAlerts(response) {
  try {
    const { alerts, malformedLines } = await readAlertRecords(dataPath);
    sendJson(response, 200, {
      alerts: alerts.reverse(),
      source: dataPath,
      loaded: alerts.length,
      malformedLines,
      truncated: false,
      updatedAt: new Date().toISOString(),
    });
  } catch (error) {
    sendJson(response, 503, {
      error: `Cannot read Snort JSON log at ${dataPath}: ${error.message}`,
      source: dataPath,
    });
  }
}

async function serveGeoAlerts(response) {
  const { reader, state, lastUpdated, updateError } = geoIpService.getStatus();
  if (!reader) {
    sendJson(response, 503, {
      error: updateError || "MaxMind GeoLite2 City database is unavailable.",
      state,
    });
    return;
  }

  try {
    const fileStat = await stat(dataPath);
    const cacheKey = `${fileStat.mtimeMs}:${fileStat.size}:${geoIpService.getStatus().version}`;
    if (!geoAlertsCache || geoAlertsCache.key !== cacheKey) {
      const { alerts } = await readAlertRecords(dataPath);
      geoAlertsCache = {
        key: cacheKey,
        ...aggregateAlertLocations(alerts, reader),
        alertCount: alerts.length,
      };
    }
    sendJson(response, 200, {
      locations: geoAlertsCache.locations,
      unmappedAddresses: geoAlertsCache.unmappedAddresses,
      alertCount: geoAlertsCache.alertCount,
      databaseUpdatedAt: lastUpdated,
    });
  } catch (error) {
    sendJson(response, 503, {
      error: `Cannot build IP geolocation summary: ${error.message}`,
    });
  }
}

async function serveStatic(response, pathname) {
  let decodedPath;
  try {
    decodedPath = decodeURIComponent(pathname);
  } catch {
    response.writeHead(400).end("Bad request");
    return;
  }

  const relativePath = decodedPath === "/" ? "index.html" : decodedPath.slice(1);
  const filePath = path.resolve(distPath, relativePath);
  if (!filePath.startsWith(`${distPath}${path.sep}`) && filePath !== distPath) {
    response.writeHead(403).end("Forbidden");
    return;
  }

  try {
    const fileStat = await stat(filePath);
    if (!fileStat.isFile()) {
      throw new Error("Not a file");
    }
    response.writeHead(200, {
      "content-type": mimeTypes[path.extname(filePath)] ?? "application/octet-stream",
    });
    createReadStream(filePath).pipe(response);
  } catch {
    if (path.extname(relativePath) && !/^ip\/[^/]+\/?$/.test(relativePath)) {
      response.writeHead(404).end("Not found");
      return;
    }
    response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    createReadStream(path.join(distPath, "index.html")).pipe(response);
  }
}

const server = createServer((request, response) => {
  const url = new URL(request.url ?? "/", "http://127.0.0.1");
  if (url.pathname.startsWith("/rules-api/")) {
    proxyRulesApi(request, response, url, rulesApiSocket);
    return;
  }
  if (url.pathname.startsWith("/api/malware/")) {
    void handleMalwareApi(request, response, url);
    return;
  }
  if (request.method !== "GET") {
    sendJson(response, 405, { error: "Only GET requests are supported." });
    return;
  }

  if (url.pathname === "/api/health") {
    sendJson(response, 200, { status: "ok", source: dataPath });
  } else if (url.pathname === "/api/alerts") {
    void serveAlerts(response);
  } else if (url.pathname === "/api/geo/alerts") {
    void serveGeoAlerts(response);
  } else if (url.pathname.startsWith("/api/")) {
    sendJson(response, 404, { error: "API route not found." });
  } else {
    void serveStatic(response, url.pathname);
  }
});

server.listen(port, host, () => {
  console.info(`Snort Watch API listening on http://${host}:${port}`);
  console.info(`Reading JSON alerts from ${dataPath}`);
  void malwareScanService.start().catch((error) =>
    console.error(`Malware scan history initialization failed: ${error.message}`),
  );
  void geoIpService.start().catch((error) =>
    console.error(`MaxMind geolocation initialization failed: ${error.message}`),
  );
});

async function shutdown() {
  geoIpService.stop();
  await malwareScanService.stop();
  server.close(() => process.exit(0));
}

process.on("SIGTERM", () => void shutdown());
process.on("SIGINT", () => void shutdown());
