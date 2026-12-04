"use strict";

const byId = (id) => document.getElementById(id);
const number = new Intl.NumberFormat();
const clock = new Intl.DateTimeFormat(undefined, { timeStyle: "medium" });
const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: "short", timeStyle: "medium" });
const categories = ["FLOODING", "SPOOFING", "FUZZING", "REPLAY"];
const idle = ["ready", "complete", "failed"];
let reportText = "";
let latestStatus;
let trafficBusy = false;
let copyTimer;
let incidentRecords = [];
let selectedIncident;
let incidentRequest = 0;
let updates = [];
let selectedUpdate;
let updateBusy = false;

function make(tag, text = "", className = "") {
    const element = document.createElement(tag);
    element.textContent = text;
    if (className) element.className = className;
    return element;
}

function tableRow(...values) {
    const row = make("tr");
    for (const value of values) {
        const cell = make("td");
        cell.append(value);
        row.append(cell);
    }
    return row;
}

function rows(id, items, columns, emptyText) {
    if (items.length === 0) {
        const row = tableRow(emptyText);
        row.firstChild.colSpan = columns;
        row.firstChild.className = "feed-empty";
        items = [row];
    }
    byId(id).replaceChildren(...items);
}

function titleCase(value) {
    return value.toLowerCase().replace(/(^|[ _-])([a-z])/g, (_, separator, letter) =>
        (separator ? " " : "") + letter.toUpperCase());
}

function displayError(id, text = "") {
    const element = byId(id);
    element.textContent = text;
    element.hidden = !text;
}

async function request(path, data) {
    const options = { cache: "no-store", signal: AbortSignal.timeout(5000) };
    if (data !== undefined) {
        options.method = "POST";
        options.headers = { "Content-Type": "application/json" };
        options.body = JSON.stringify(data);
    }
    const response = await fetch(path, options);
    const json = await response.json().catch(() => null);
    if (!response.ok) throw new Error(json?.error ?? "The local server returned HTTP " + response.status + ".");
    if (json === null) throw new Error("The local server returned an unexpected response.");
    return json;
}

function severity(value) {
    return make("span", titleCase(value), "severity " + value.toLowerCase());
}

function formatClock(seconds) {
    return clock.format(seconds * 1000);
}

function renderStatus(data) {
    latestStatus = data;
    const active = !idle.includes(data.phase);
    byId("start").disabled = trafficBusy || active;
    byId("anomaly").disabled = trafficBusy || active;
    byId("anomaly-category").disabled = trafficBusy || active;
    const metrics = {
        uptime: data.elapsed.toFixed(1) + "s", frames: number.format(data.frames),
        "alert-count": number.format(data.alertCount), rate: number.format(data.rate),
        "fixture-count": number.format(data.fixtureFrames), trained: data.trained,
        "baseline-total": data.ecus.length,
    };
    for (const [id, value] of Object.entries(metrics)) byId(id).textContent = value;
    byId("baseline-progress").max = data.ecus.length;
    byId("baseline-progress").value = data.trained;
    byId("rules-state").textContent = active ? "Active" : data.phase === "ready" ? "Ready" : "Stopped";
    const badge = byId("data-mode");
    badge.dataset.mode = active ? "live" : data.phase;
    badge.lastElementChild.textContent = active ? "Live simulation" :
        { ready: "Ready", complete: "Run complete", failed: "Run error" }[data.phase];
    const scenario = data.scenario === "anomaly" ? "Cybersecurity anomaly" : "Normal CAN traffic";
    byId("status").textContent = data.phase === "ready" ? "Choose a traffic scenario to start." :
        scenario + " · " + data.trained + " of " + data.ecus.length + " baselines learned.";
    const example = data.anomalyCategory && data.anomalyExample ?
        titleCase(data.anomalyCategory) + " · " + data.anomalyExample : "";
    byId("anomaly-readout").textContent = example;
    byId("anomaly-readout").hidden = !example;
    displayError("error", data.error);

    rows("ecu-rows", data.ecus.map((ecu) => {
        const status = ecu.frames ? (active ? "Active" : "Seen") : "Waiting";
        const badge = make("span", status, "ecu-status " + status.toLowerCase());
        badge.prepend(make("i"));
        return tableRow(make("code", ecu.id), ecu.name, badge, number.format(ecu.frames), make("code", ecu.version));
    }), 5, "No virtual ECUs loaded.");
    rows("traffic-rows", data.traffic.map((item) => {
        const time = item.traceOffset == null ? formatClock(item.timestamp) : "+" + item.traceOffset.toFixed(3) + "s";
        return tableRow(make("time", time), make("code", item.id + (item.extended ? " (ext)" : "")),
            make("code", item.payload || "—"), item.fixture ? "Saved example" : "Virtual bus");
    }), 4, "No traffic in this run yet.");
    const alerts = data.alerts.slice(0, 5);
    rows("feed", alerts.map((alert) => tableRow(make("time", formatClock(alert.timestamp)),
        severity(alert.severity), titleCase(alert.type), make("code", alert.id), make("span", alert.detail, "reason")
    )), 5, "No alerts in this run yet.");

    const max = Math.max(1, ...Object.values(data.alertTypes));
    const totals = categories.map((type) => [type, data.alertTypes[type] ?? 0]);
    byId("summary-rows").replaceChildren(...totals.map(([type, count]) => {
        const item = make("li");
        const meter = make("meter", "", type.toLowerCase());
        meter.max = max;
        meter.value = count;
        meter.setAttribute("aria-hidden", "true");
        item.append(make("span", titleCase(type)), meter, make("strong", number.format(count)));
        return item;
    }));
    reportText = [
        "AutoShield · CAN Bus Monitor", data.runId ? scenario : "Ready",
        ...(example ? [example] : []),
        "Uptime " + metrics.uptime + " | Observed frames " + metrics.frames + " | Alerts " + metrics["alert-count"],
        "Bus rate " + metrics.rate + " fps | Scenario observations " + metrics["fixture-count"],
        ...data.ecus.map((ecu) => [ecu.id, ecu.name, ecu.version, ecu.frames + " frames"].join("  ")),
        ...alerts.map((alert) => [formatClock(alert.timestamp), alert.type, alert.id, alert.detail].join("  ")),
        ...totals.map(([type, count]) => type + " " + number.format(count)),
    ].join("\n");
}

async function refreshStatus() {
    try {
        const priorPhase = latestStatus?.phase;
        const snapshot = await request("/api/status");
        renderStatus(snapshot);
        if (!idle.includes(snapshot.phase)) {
            if (snapshot.alertCount) void loadIncidents();
            window.setTimeout(refreshStatus, 500);
        } else if (priorPhase && !idle.includes(priorPhase)) {
            void loadIncidents();
            void loadUpdates();
        }
    } catch (error) {
        displayError("error", error.message);
        window.setTimeout(refreshStatus, 1500);
    }
}

async function startTraffic(scenario, category) {
    if (trafficBusy) return;
    trafficBusy = true;
    renderStatus(latestStatus);
    displayError("traffic-error");
    try {
        const snapshot = await request("/api/start", { scenario, category });
        trafficBusy = false;
        renderStatus(snapshot);
        void loadUpdates();
        window.setTimeout(refreshStatus, 500);
    } catch (error) {
        trafficBusy = false;
        renderStatus(latestStatus);
        displayError("traffic-error", error.message);
    }
}

byId("start").addEventListener("click", () => startTraffic("normal"));
byId("anomaly").addEventListener("click", () => startTraffic("anomaly", byId("anomaly-category").value));
byId("copy").addEventListener("click", async () => {
    const label = byId("copy-label");
    try {
        if (!reportText) throw new Error("There is no traffic report yet.");
        await navigator.clipboard.writeText(reportText);
        label.textContent = "Copied";
        window.clearTimeout(copyTimer);
        copyTimer = window.setTimeout(() => { label.textContent = "Copy traffic report"; }, 1300);
    } catch (error) {
        displayError("error", error.message || "The traffic report could not be copied.");
    }
});

const examples = {
    replay: ["Rule-based detector", "Off-cadence repetition",
        "Repeated payloads on their expected schedule are normal. The rule flags fast consecutive repeats for review."],
    fuzzing: ["Rules and statistical detector", "Unexpected payload",
        "Rules check payload length and ranges. The statistical detector compares decoded signals to their baselines."],
    spoofing: ["Rule-based detector", "Unexpected CAN ID or rate",
        "The rule checks IDs against the modeled inventory and compares known-ID rates with expected schedules."],
    flooding: ["Rules and statistical detector", "Traffic imbalance",
        "The rules check whether an ID dominates a recent frame window. The statistical detector also checks short inter-arrival intervals."],
};
const exampleButtons = document.querySelectorAll("[data-example]");
for (const button of exampleButtons) {
    button.addEventListener("click", () => {
        for (const item of exampleButtons) item.setAttribute("aria-pressed", String(item === button));
        const [layer, title, detail] = examples[button.dataset.example];
        byId("example-layer").textContent = layer;
        byId("example-title").textContent = title;
        byId("example-detail").textContent = detail;
    });
}

async function loadTara() {
    try {
        const data = await request("/api/tara");
        rows("tara-rows", data.map((item) => tableRow(
            item.asset_id + " · " + item.asset,
            item.threat_id + " · " + item.threat,
            item.risk_id + " · " + item.risk,
            item.goal_id + " · " + item.goal,
            item.protection + " Residual risk " + item.residual_risk + "."
        )), 5, "No threat records.");
    } catch (error) {
        displayError("tara-error", error.message);
    }
}

function fields(id, pairs) {
    byId(id).replaceChildren(...pairs.flatMap(([name, value]) => [make("dt", name), make("dd", value)]));
}

function timeline(id, events, detail) {
    byId(id).replaceChildren(...events.map((event) => {
        const item = make("li");
        item.append(make("time", dateTime.format(new Date(event.timestamp))),
            make("strong", titleCase(event.state ?? event.status)), make("span", event[detail]));
        return item;
    }));
}

const incidentActions = {
    DETECTED: ["UNDER_REVIEW", "Acknowledge and review"],
    UNDER_REVIEW: ["MITIGATED", "Record mitigation"],
    MITIGATED: ["CLOSED", "Close incident"],
};

function renderIncident() {
    const incident = incidentRecords.find((row) => row.id === selectedIncident);
    byId("incident-detail").hidden = !incident;
    if (!incident) return;
    byId("incident-detail-title").textContent = incident.ecu + " · " + titleCase(incident.category);
    fields("incident-fields", [
        ["Incident ID", incident.id], ["CAN ID", incident.can_id], ["Related threat", incident.threat],
        ["First observation", incident.observations], ["Latest observation", incident.latest_observation],
        ["Recommended response", incident.response],
    ]);
    timeline("incident-history", incident.history, "note");
    const action = incidentActions[incident.status];
    byId("incident-action").hidden = !action;
    if (action) byId("incident-next").textContent = action[1];
}

async function loadIncidents() {
    const generation = ++incidentRequest;
    const query = new URLSearchParams();
    for (const [key, value] of new FormData(byId("incident-filters"))) {
        if (value) query.set(key, value);
    }
    const suffix = query.size ? "?" + query : "";
    byId("incident-export").href = "/api/incidents/report" + suffix;
    try {
        const data = await request("/api/incidents" + suffix);
        if (generation !== incidentRequest) return;
        incidentRecords = data;
        rows("incident-rows", data.map((incident) => {
            const view = make("button", "View history", "report");
            view.type = "button";
            view.setAttribute("aria-label", "View " + incident.ecu + " incident " + incident.id);
            view.addEventListener("click", () => {
                selectedIncident = incident.id;
                byId("incident-note").value = "";
                renderIncident();
                byId("incident-detail-title").tabIndex = -1;
                byId("incident-detail-title").focus();
            });
            return tableRow(dateTime.format(new Date(incident.timestamp)), incident.ecu, titleCase(incident.category),
                severity(incident.severity), titleCase(incident.status), number.format(incident.occurrences), view);
        }), 7, "No incidents match these filters.");
        renderIncident();
    } catch (error) {
        if (generation === incidentRequest) displayError("incident-error", error.message);
    }
}

byId("incident-filters").addEventListener("change", () => {
    displayError("incident-error");
    void loadIncidents();
});
byId("incident-action").addEventListener("submit", async (event) => {
    event.preventDefault();
    const incident = incidentRecords.find((row) => row.id === selectedIncident);
    const status = incidentActions[incident?.status]?.[0];
    const button = byId("incident-next");
    if (!status || button.disabled) return;
    button.disabled = true;
    displayError("incident-error");
    try {
        await request("/api/incidents/transition", { id: incident.id, status, note: byId("incident-note").value });
        byId("incident-note").value = "";
        await loadIncidents();
    } catch (error) {
        displayError("incident-error", error.message);
    } finally {
        button.disabled = false;
    }
});

const updateActions = {
    verify: "Verify package", approve: "Authorize update", install: "Begin installation",
    stage: "Write simulated image", validate: "Run post-installation check",
};
const checkNames = {
    integrity: "SHA-256 integrity", authenticity: "Ed25519 signature",
    target_compatibility: "Target compatibility", version_compatibility: "Version compatibility",
    authorization: "Authorization", preconditions: "Installation preconditions",
    post_installation: "Post-installation verification",
};

function renderUpdate() {
    const update = updates.find((record) => record.id === selectedUpdate);
    byId("package-detail").hidden = !update;
    if (!update) return;
    const pkg = update.package;
    byId("package-title").textContent = "Version " + pkg.version + " · " + titleCase(update.state);
    fields("package-fields", [
        ["Package ID", pkg.package_id], ["Image file", pkg.filename],
        ["Target and profile", pkg.target_ecu + " · " + pkg.model + " · " + pkg.platform],
        ["Compatible from", pkg.compatible_from], ["SHA-256", pkg.sha256],
        ...Object.entries(checkNames).map(([key, name]) => [
            name, key in update.checks ? (update.checks[key] ? "Passed" : "Failed") : "Pending",
        ]),
        ["Approved by", update.approved_by ?? "—"],
    ]);
    timeline("package-history", update.history, "detail");
    const next = byId("package-next");
    next.hidden = !update.next_action;
    next.disabled = updateBusy;
    next.textContent = updateActions[update.next_action] ?? "";
}

function fillOptions(select, items, selected) {
    select.replaceChildren(...items.map(([value, label]) => {
        const option = make("option", label);
        option.value = value;
        return option;
    }));
    if (items.some(([value]) => value === selected)) select.value = selected;
}

let updateRequest = 0;
async function loadUpdates() {
    const generation = ++updateRequest;
    try {
        const data = await request("/api/updates");
        if (generation !== updateRequest) return;
        updates = data.updates;
        const target = byId("package-ecu");
        fillOptions(target, data.inventory.map((ecu) => [ecu.id, ecu.name]), target.value);
        byId("package-create").disabled = updateBusy || !data.inventory.length;
        const picker = byId("package-list");
        byId("package-picker").hidden = !updates.length;
        fillOptions(picker, updates.map((update) => [update.id,
            update.ecu_id + " · " + update.package.version + " · " + titleCase(update.scenario) +
            " · " + titleCase(update.state)
        ]), selectedUpdate);
        selectedUpdate = picker.value;
        rows("inventory-rows", data.inventory.map((ecu) => tableRow(
            ecu.name, make("code", ecu.version), make("code", ecu.installed_version),
            make("code", ecu.available_version), ecu.eligible ? "Ready" : "Wait"
        )), 5, "No inventory records.");
        const open = new Set([...byId("version-history").querySelectorAll("details[open]")].map((item) => item.dataset.ecu));
        byId("version-history").replaceChildren(...data.inventory.map((ecu) => {
            const history = make("details");
            history.dataset.ecu = ecu.id;
            history.open = open.has(ecu.id);
            history.append(make("summary", ecu.name + " version history"));
            const list = make("ol", "", "timeline");
            for (const entry of ecu.version_history) {
                const item = make("li");
                item.append(make("time", dateTime.format(new Date(entry.timestamp))),
                    make("strong", entry.version), make("span", entry.update_id ?? "Initial release"));
                list.append(item);
            }
            history.append(list);
            return history;
        }));
        renderUpdate();
    } catch (error) {
        if (generation === updateRequest) displayError("update-error", error.message);
    }
}

async function updateAction(path, input) {
    if (updateBusy) return;
    updateBusy = true;
    byId("package-create").disabled = true;
    byId("package-next").disabled = true;
    displayError("update-error");
    displayError("update-feedback");
    try {
        const result = await request(path, input);
        selectedUpdate = result.id;
        displayError("update-feedback", result.history.at(-1).detail);
        await loadUpdates();
        renderStatus(await request("/api/status"));
    } catch (error) {
        displayError("update-error", error.message);
    } finally {
        updateBusy = false;
        byId("package-create").disabled = !byId("package-ecu").options.length;
        renderUpdate();
    }
}

byId("package-list").addEventListener("change", (event) => {
    selectedUpdate = event.target.value;
    displayError("update-error");
    displayError("update-feedback");
    renderUpdate();
});
byId("package-form").addEventListener("submit", (event) => {
    event.preventDefault();
    void updateAction("/api/updates", { ecu: byId("package-ecu").value, scenario: byId("package-scenario").value });
});
byId("package-next").addEventListener("click", () => {
    const update = updates.find((record) => record.id === selectedUpdate);
    if (update?.next_action) {
        void updateAction("/api/updates/action", { id: update.id, action: update.next_action });
    }
});

void refreshStatus();
void loadTara();
void loadIncidents();
void loadUpdates();
